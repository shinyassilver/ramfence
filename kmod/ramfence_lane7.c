// SPDX-License-Identifier: Dual MIT/GPL
/*
 * ramfence_lane7.c — Linux bio block device isolating one dead DDR4 x8 DRAM chip.
 *
 * Maps a physical DRAM rank excluded from the Linux buddy allocator via `memmap=`
 * and exposes `/dev/ramfence_lane0` (4 KiB block device suitable for high-priority
 * DRAM-speed swap, KVM guest cold-page tiering, or scratch storage) while completely
 * avoiding `bad_lane` (0..7) on every single read and write:
 *
 *   - compress=0 (default): fixed 4,688-byte physical slots (87.37% raw recovery,
 *     lock-free per page, ~2.7-3.5 GiB/s per core with inline hardware CRC32C).
 *   - compress=1: LZ4 pre-compression + zero-page fast path + 15-class 256 KiB
 *     slab store with 100% healthy-RAM metadata (~150-260% effective capacity).
 *
 * Usage:
 *   1. On AMD AM4/AM5 (no case opening): disable Memory Interleaving (and
 *      Chipselect Interleaving for dual-rank sticks) in BIOS AMD CBS -> UMC.
 *   2. Reserve the bad channel/rank at boot via `memmap=<SIZE>$<PHYS_BASE>`.
 *   3. Load the module:
 *      sudo insmod ramfence_lane7.ko phys_base=0x100000000 phys_size=0x400000000 bad_lane=4 compress=1
 *   4. Activate as high-priority DRAM swap:
 *      sudo mkswap /dev/ramfence_lane0
 *      sudo swapon -p 100 /dev/ramfence_lane0
 */

#include <linux/atomic.h>
#include <linux/bio.h>
#include <linux/bitmap.h>
#include <linux/blkdev.h>
#include <linux/cpumask.h>
#include <linux/device.h>
#include <linux/highmem.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sysfs.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "ramfence_lane7_core.h"
#include "ramfence_lane7_slab.h"

#if IS_ENABLED(CONFIG_LZ4_COMPRESS) && IS_ENABLED(CONFIG_LZ4_DECOMPRESS)
#include <linux/lz4.h>
#define LANE7_HAVE_KERNEL_LZ4 1

static int lane7_kern_lz4_compress(const uint8_t *src, uint8_t *dst, int src_len,
				   int dst_cap, void *workmem)
{
	return LZ4_compress_default((const char *)src, (char *)dst, src_len, dst_cap, workmem);
}

static int lane7_kern_lz4_decompress(const uint8_t *src, uint8_t *dst, int comp_len,
				     int dst_cap)
{
	return LZ4_decompress_safe((const char *)src, (char *)dst, comp_len, dst_cap);
}
#else
#define LANE7_HAVE_KERNEL_LZ4 0
#endif

static unsigned long opt_phys_base;
module_param_named(phys_base, opt_phys_base, ulong, 0444);
MODULE_PARM_DESC(phys_base, "Physical base address of memmap-reserved DRAM range (hex)");

static unsigned long opt_phys_size;
module_param_named(phys_size, opt_phys_size, ulong, 0444);
MODULE_PARM_DESC(phys_size, "Size in bytes of memmap-reserved DRAM range (hex)");

static unsigned int opt_bad_lane = 4;
module_param_named(bad_lane, opt_bad_lane, uint, 0444);
MODULE_PARM_DESC(bad_lane, "Dead DDR4 byte lane to skip completely (0..7, default 4 = Chip D4)");

static bool verify_crc = true;
module_param(verify_crc, bool, 0644);
MODULE_PARM_DESC(verify_crc, "Verify per-page inline CRC32C on every read (default: true)");

static bool selftest_corrupt_lane;
module_param(selftest_corrupt_lane, bool, 0644);
MODULE_PARM_DESC(selftest_corrupt_lane,
		 "Fault-injection mode: overwrite bad_lane with garbage on every write (default: false)");

static bool opt_compress;
module_param_named(compress, opt_compress, bool, 0444);
MODULE_PARM_DESC(compress, "Enable LZ4 pre-compression + 15-class 7/8th-lane slab store (default: false)");

static unsigned int opt_logical_ratio_pct = 150;
module_param_named(logical_ratio_pct, opt_logical_ratio_pct, uint, 0444);
MODULE_PARM_DESC(logical_ratio_pct,
		 "Advertised logical capacity as % of phys_size when compress=1 (50..400, default: 150)");

struct lane7_cpu_scratch {
	spinlock_t lock;
	void *workmem;
	uint8_t *stage;
};

struct lane7_dev {
	struct gendisk *disk;
	int major;
	uint8_t *virt_base;
	unsigned long phys_base;
	unsigned long phys_size;
	unsigned int bad_lane;
	bool compress;
	u64 num_pages;

	/* Uncompressed mode (compress=0) */
	unsigned long *written_bm;  /* 1 bit per 4 KiB logical page in healthy kernel RAM */
	atomic64_t used_pages;
	atomic64_t reads;
	atomic64_t writes;
	atomic64_t crc_errors;

	/* Compressed slab mode (compress=1) */
	struct lane7_slab slab;
	struct lane7_cpu_scratch *cpu_scratch;
	unsigned int nr_scratch;
};

static struct lane7_dev *g_dev;

static s64 lane7_get_reads(const struct lane7_dev *dev)
{
	return dev->compress ? lane7_stat_read(&dev->slab.reads) : atomic64_read(&dev->reads);
}

static s64 lane7_get_writes(const struct lane7_dev *dev)
{
	return dev->compress ? lane7_stat_read(&dev->slab.writes) : atomic64_read(&dev->writes);
}

static s64 lane7_get_crc_errors(const struct lane7_dev *dev)
{
	return dev->compress ? lane7_stat_read(&dev->slab.crc_errors) : atomic64_read(&dev->crc_errors);
}

static s64 lane7_get_used_pages(const struct lane7_dev *dev)
{
	return dev->compress ? lane7_stat_read(&dev->slab.used_pages) : atomic64_read(&dev->used_pages);
}

/* Live telemetry exported under /sys/block/ramfence_lane0/lane7/ */
static ssize_t reads_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", lane7_get_reads(dev));
}
static DEVICE_ATTR_RO(reads);

static ssize_t writes_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", lane7_get_writes(dev));
}
static DEVICE_ATTR_RO(writes);

static ssize_t crc_errors_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", lane7_get_crc_errors(dev));
}
static DEVICE_ATTR_RO(crc_errors);

static ssize_t used_pages_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", lane7_get_used_pages(dev));
}
static DEVICE_ATTR_RO(used_pages);

static ssize_t total_pages_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%llu\n", dev->num_pages);
}
static DEVICE_ATTR_RO(total_pages);

static ssize_t bad_lane_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%u\n", dev->bad_lane);
}
static DEVICE_ATTR_RO(bad_lane);

static ssize_t phys_base_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%#lx\n", dev->phys_base);
}
static DEVICE_ATTR_RO(phys_base);

static ssize_t phys_size_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%#lx\n", dev->phys_size);
}
static DEVICE_ATTR_RO(phys_size);

static ssize_t compress_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%u\n", dev->compress ? 1U : 0U);
}
static DEVICE_ATTR_RO(compress);

static ssize_t zero_pages_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", dev->compress ? lane7_stat_read(&dev->slab.zero_pages) : 0LL);
}
static DEVICE_ATTR_RO(zero_pages);

static ssize_t compressed_pages_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", dev->compress ? lane7_stat_read(&dev->slab.compressed_pages) : 0LL);
}
static DEVICE_ATTR_RO(compressed_pages);

static ssize_t raw_pages_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n",
			  dev->compress ? lane7_stat_read(&dev->slab.raw_pages) : atomic64_read(&dev->used_pages));
}
static DEVICE_ATTR_RO(raw_pages);

static ssize_t phys_used_bytes_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;
	s64 used = dev->compress ? lane7_stat_read(&dev->slab.phys_used_bytes)
				 : atomic64_read(&dev->used_pages) * (s64)LANE7_PHYS_SLOT;

	return sysfs_emit(buf, "%lld\n", used);
}
static DEVICE_ATTR_RO(phys_used_bytes);

static ssize_t pool_full_errors_show(struct device *d, struct device_attribute *attr, char *buf)
{
	struct lane7_dev *dev = dev_to_disk(d)->private_data;

	return sysfs_emit(buf, "%lld\n", dev->compress ? lane7_stat_read(&dev->slab.pool_full_errors) : 0LL);
}
static DEVICE_ATTR_RO(pool_full_errors);

static struct attribute *lane7_sysfs_attrs[] = {
	&dev_attr_reads.attr,
	&dev_attr_writes.attr,
	&dev_attr_crc_errors.attr,
	&dev_attr_used_pages.attr,
	&dev_attr_total_pages.attr,
	&dev_attr_bad_lane.attr,
	&dev_attr_phys_base.attr,
	&dev_attr_phys_size.attr,
	&dev_attr_compress.attr,
	&dev_attr_zero_pages.attr,
	&dev_attr_compressed_pages.attr,
	&dev_attr_raw_pages.attr,
	&dev_attr_phys_used_bytes.attr,
	&dev_attr_pool_full_errors.attr,
	NULL,
};

static const struct attribute_group lane7_sysfs_group = {
	.name = "lane7",
	.attrs = lane7_sysfs_attrs,
};

static void lane7_free_cpu_scratch(struct lane7_dev *dev)
{
	unsigned int cpu;

	if (!dev->cpu_scratch)
		return;
	for (cpu = 0; cpu < dev->nr_scratch; cpu++) {
		vfree(dev->cpu_scratch[cpu].workmem);
		kfree(dev->cpu_scratch[cpu].stage);
	}
	kfree(dev->cpu_scratch);
	dev->cpu_scratch = NULL;
	dev->nr_scratch = 0;
}

#if LANE7_HAVE_KERNEL_LZ4
static int lane7_alloc_cpu_scratch(struct lane7_dev *dev)
{
	unsigned int cpu;

	dev->nr_scratch = nr_cpu_ids;
	dev->cpu_scratch = kcalloc(dev->nr_scratch, sizeof(*dev->cpu_scratch), GFP_KERNEL);
	if (!dev->cpu_scratch)
		return -ENOMEM;

	for_each_possible_cpu(cpu) {
		spin_lock_init(&dev->cpu_scratch[cpu].lock);
		dev->cpu_scratch[cpu].workmem = vzalloc(LZ4_MEM_COMPRESS);
		dev->cpu_scratch[cpu].stage = kmalloc(LANE7_HEALTHY_BYTES, GFP_KERNEL);
		if (!dev->cpu_scratch[cpu].workmem || !dev->cpu_scratch[cpu].stage) {
			lane7_free_cpu_scratch(dev);
			return -ENOMEM;
		}
	}
	return 0;
}
#endif

static blk_status_t lane7_rw_page_slab(struct lane7_dev *dev, u64 page_idx,
				       void *kaddr, bool is_write)
{
	struct lane7_cpu_scratch *cs = &dev->cpu_scratch[raw_smp_processor_id()];
	int rc;

	spin_lock(&cs->lock);
	if (is_write) {
		rc = lane7_slab_write_page(&dev->slab, page_idx, (const uint8_t *)kaddr,
					   cs->stage, cs->workmem, selftest_corrupt_lane);
	} else {
		rc = lane7_slab_read_page(&dev->slab, page_idx, (uint8_t *)kaddr,
					  cs->stage, verify_crc);
	}
	spin_unlock(&cs->lock);

	if (likely(rc == 0))
		return BLK_STS_OK;
	if (rc == -ENOSPC) {
		pr_warn_ratelimited("ramfence_lane7: physical bad-rank pool full on page %llu (ENOSPC)\n",
				    page_idx);
		return BLK_STS_NOSPC;
	}
	if (!is_write)
		pr_err_ratelimited("ramfence_lane7: CRC32C/LZ4 mismatch on logical page %llu (a healthy lane flipped!)\n",
				   page_idx);
	return BLK_STS_IOERR;
}

static blk_status_t lane7_rw_page(struct lane7_dev *dev, u64 page_idx,
				  void *kaddr, bool is_write)
{
	uint8_t *slot;

	if (unlikely(page_idx >= dev->num_pages))
		return BLK_STS_IOERR;

	if (dev->compress)
		return lane7_rw_page_slab(dev, page_idx, kaddr, is_write);

	slot = dev->virt_base + page_idx * (u64)LANE7_PHYS_SLOT;

	if (is_write) {
		lane7_write_page_scalar(slot, (const uint8_t *)kaddr, dev->bad_lane);
		if (unlikely(selftest_corrupt_lane))
			lane7_corrupt_bad_lane_slot(slot, dev->bad_lane, (uint8_t)page_idx);
		/* test_and_set_bit() provides a full memory barrier ordering slot stores before visibility. */
		if (!test_and_set_bit(page_idx, dev->written_bm))
			atomic64_inc(&dev->used_pages);
		atomic64_inc(&dev->writes);
		return BLK_STS_OK;
	}

	atomic64_inc(&dev->reads);
	if (!test_bit(page_idx, dev->written_bm)) {
		memset(kaddr, 0, LANE7_LOGICAL_PAGE);
		return BLK_STS_OK;
	}
	smp_rmb();

	if (!lane7_read_page_scalar((uint8_t *)kaddr, slot, dev->bad_lane, verify_crc)) {
		atomic64_inc(&dev->crc_errors);
		pr_err_ratelimited("ramfence_lane7: CRC32C mismatch on logical page %llu (a healthy lane flipped!)\n",
				   page_idx);
		return BLK_STS_IOERR;
	}
	return BLK_STS_OK;
}

static void lane7_submit_bio(struct bio *bio)
{
	struct lane7_dev *dev = bio->bi_bdev->bd_disk->private_data;
	struct bio_vec bvec;
	struct bvec_iter iter;
	sector_t sector = bio->bi_iter.bi_sector;
	bool is_write = op_is_write(bio_op(bio));
	blk_status_t sts = BLK_STS_OK;

	if (unlikely(bio_op(bio) == REQ_OP_DISCARD)) {
		u64 p = sector >> 3;
		u64 end_p = (sector + (bio->bi_iter.bi_size >> 9)) >> 3;

		while (p < end_p && p < dev->num_pages) {
			if (dev->compress) {
				lane7_slab_discard_page(&dev->slab, p);
			} else if (test_and_clear_bit(p, dev->written_bm)) {
				atomic64_dec(&dev->used_pages);
			}
			p++;
		}
		bio_endio(bio);
		return;
	}

	if (unlikely((sector & 7) || (bio->bi_iter.bi_size & (LANE7_LOGICAL_PAGE - 1)))) {
		bio->bi_status = BLK_STS_IOERR;
		bio_endio(bio);
		return;
	}

	bio_for_each_segment(bvec, bio, iter) {
		unsigned int off = 0;
		void *kaddr;

		if (unlikely(bvec.bv_len & (LANE7_LOGICAL_PAGE - 1))) {
			sts = BLK_STS_IOERR;
			break;
		}
		kaddr = bvec_kmap_local(&bvec);
		while (off < bvec.bv_len) {
			u64 page_idx = sector >> 3;

			sts = lane7_rw_page(dev, page_idx, (uint8_t *)kaddr + off, is_write);
			if (unlikely(sts != BLK_STS_OK))
				break;
			off += LANE7_LOGICAL_PAGE;
			sector += 8;
		}
		kunmap_local(kaddr);
		if (unlikely(sts != BLK_STS_OK))
			break;
	}

	bio->bi_status = sts;
	bio_endio(bio);
}

static const struct block_device_operations lane7_fops = {
	.owner = THIS_MODULE,
	.submit_bio = lane7_submit_bio,
};

static int __init ramfence_lane7_init(void)
{
	struct lane7_dev *dev;
	struct gendisk *disk;
	u64 n_pages;
	uint32_t crc_check;
	int err;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
	struct queue_limits lim = {
		.logical_block_size = LANE7_LOGICAL_PAGE,
		.physical_block_size = LANE7_LOGICAL_PAGE,
		.max_hw_discard_sectors = UINT_MAX,
		.max_discard_segments = 1,
		.discard_granularity = LANE7_LOGICAL_PAGE,
#ifdef BLK_FEAT_SYNCHRONOUS
		.features = BLK_FEAT_SYNCHRONOUS | BLK_FEAT_NOWAIT,
#endif
	};
#endif

	crc_check = lane7_crc32c((const uint8_t *)LANE7_CRC32C_CHECK_STR, 9);
	if (crc_check != LANE7_CRC32C_CHECK_VAL) {
		pr_err("ramfence_lane7: CRC32C self-check failed (got %#x want %#x)\n",
		       crc_check, LANE7_CRC32C_CHECK_VAL);
		return -EIO;
	}

	if (opt_bad_lane > 7) {
		pr_err("ramfence_lane7: bad_lane=%u must be in 0..7\n", opt_bad_lane);
		return -EINVAL;
	}
	if (!opt_phys_base || (opt_phys_base & 7)) {
		pr_err("ramfence_lane7: invalid phys_base=%#lx (must be non-zero and 8-byte aligned)\n",
		       opt_phys_base);
		return -EINVAL;
	}

	if (opt_compress) {
#if !LANE7_HAVE_KERNEL_LZ4
		pr_err("ramfence_lane7: compress=1 requested but kernel lacks CONFIG_LZ4_COMPRESS/DECOMPRESS\n");
		return -EOPNOTSUPP;
#endif
		if (opt_logical_ratio_pct < 50 || opt_logical_ratio_pct > 400) {
			pr_err("ramfence_lane7: logical_ratio_pct=%u must be in 50..400\n",
			       opt_logical_ratio_pct);
			return -EINVAL;
		}
		if (opt_phys_size < LANE7_SLAB_REGION_BYTES) {
			pr_err("ramfence_lane7: compress=1 requires phys_size >= %u B\n",
			       LANE7_SLAB_REGION_BYTES);
			return -EINVAL;
		}
		n_pages = lane7_slab_logical_pages(opt_phys_size, opt_logical_ratio_pct);
	} else {
		if (opt_phys_size < LANE7_PHYS_SLOT) {
			pr_err("ramfence_lane7: invalid phys_size=%#lx (must be >= %u B)\n",
			       opt_phys_size, LANE7_PHYS_SLOT);
			return -EINVAL;
		}
		n_pages = lane7_num_pages(opt_phys_size);
	}

	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;

	dev->phys_base = opt_phys_base;
	dev->phys_size = opt_phys_size;
	dev->bad_lane = opt_bad_lane;
	dev->compress = opt_compress;
	dev->num_pages = n_pages;

	/* Map the memmap-reserved physical DRAM rank as write-back cached memory. */
	dev->virt_base = memremap(opt_phys_base, opt_phys_size, MEMREMAP_WB);
	if (!dev->virt_base) {
		pr_err("ramfence_lane7: memremap(%#lx, %#lx) failed (is the range Reserved via memmap=?)\n",
		       opt_phys_base, opt_phys_size);
		err = -ENOMEM;
		goto err_free_dev;
	}

	if (dev->compress) {
#if LANE7_HAVE_KERNEL_LZ4
		err = lane7_alloc_cpu_scratch(dev);
		if (err)
			goto err_unmap;
		err = lane7_slab_init(&dev->slab, dev->virt_base, opt_phys_size, n_pages,
				      opt_bad_lane, lane7_kern_lz4_compress, lane7_kern_lz4_decompress);
		if (err)
			goto err_free_scratch;
#endif
	} else {
		dev->written_bm = vzalloc(BITS_TO_LONGS(n_pages) * sizeof(unsigned long));
		if (!dev->written_bm) {
			err = -ENOMEM;
			goto err_unmap;
		}
	}

	dev->major = register_blkdev(0, "ramfence_lane7");
	if (dev->major < 0) {
		err = dev->major;
		goto err_free_store;
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
	disk = blk_alloc_disk(&lim, NUMA_NO_NODE);
#else
	disk = blk_alloc_disk(NUMA_NO_NODE);
#endif
	if (IS_ERR_OR_NULL(disk)) {
		err = disk ? PTR_ERR(disk) : -ENOMEM;
		goto err_unreg;
	}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
	blk_queue_logical_block_size(disk->queue, LANE7_LOGICAL_PAGE);
	blk_queue_physical_block_size(disk->queue, LANE7_LOGICAL_PAGE);
	blk_queue_max_discard_sectors(disk->queue, UINT_MAX);
	disk->queue->limits.discard_granularity = LANE7_LOGICAL_PAGE;
	blk_queue_flag_set(QUEUE_FLAG_SYNCHRONOUS, disk->queue);
#endif

	disk->major = dev->major;
	disk->first_minor = 0;
	disk->minors = 1;
	disk->fops = &lane7_fops;
	disk->private_data = dev;
	strscpy(disk->disk_name, "ramfence_lane0", DISK_NAME_LEN);
	set_capacity(disk, n_pages * 8ULL);  /* 512-byte sectors */

	err = add_disk(disk);
	if (err)
		goto err_put_disk;

	err = sysfs_create_group(&disk_to_dev(disk)->kobj, &lane7_sysfs_group);
	if (err) {
		pr_err("ramfence_lane7: failed to create sysfs group (%d)\n", err);
		goto err_del_disk;
	}

	dev->disk = disk;
	g_dev = dev;

	pr_info("ramfence_lane7: /dev/ramfence_lane0 ready — %llu MiB logical (%s, phys=%lu MiB @ %#lx), "
		"skipping dead byte lane %u (Chip D%u), crc32c=%s, selftest_corrupt=%s\n",
		(n_pages * LANE7_LOGICAL_PAGE) >> 20,
		dev->compress ? "compress=lz4" : "raw 87.4%",
		opt_phys_size >> 20, opt_phys_base,
		opt_bad_lane, opt_bad_lane, verify_crc ? "on" : "off",
		selftest_corrupt_lane ? "ON" : "off");
	return 0;

err_del_disk:
	del_gendisk(disk);
err_put_disk:
	put_disk(disk);
err_unreg:
	unregister_blkdev(dev->major, "ramfence_lane7");
err_free_store:
	if (dev->compress)
		lane7_slab_destroy(&dev->slab);
	else
		vfree(dev->written_bm);
#if LANE7_HAVE_KERNEL_LZ4
err_free_scratch:
	lane7_free_cpu_scratch(dev);
#endif
err_unmap:
	memunmap(dev->virt_base);
err_free_dev:
	kfree(dev);
	return err;
}

static void __exit ramfence_lane7_exit(void)
{
	struct lane7_dev *dev = g_dev;

	if (!dev)
		return;
	sysfs_remove_group(&disk_to_dev(dev->disk)->kobj, &lane7_sysfs_group);
	del_gendisk(dev->disk);
	put_disk(dev->disk);
	unregister_blkdev(dev->major, "ramfence_lane7");
	pr_info("ramfence_lane7: unloaded (compress=%u reads=%lld writes=%lld used_pages=%lld crc_errors=%lld)\n",
		dev->compress ? 1U : 0U,
		lane7_get_reads(dev),
		lane7_get_writes(dev),
		lane7_get_used_pages(dev),
		lane7_get_crc_errors(dev));
	if (dev->compress) {
		lane7_slab_destroy(&dev->slab);
		lane7_free_cpu_scratch(dev);
	} else {
		vfree(dev->written_bm);
	}
	memunmap(dev->virt_base);
	kfree(dev);
	g_dev = NULL;
}

module_init(ramfence_lane7_init);
module_exit(ramfence_lane7_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("ramfence contributors");
MODULE_DESCRIPTION("7/8th-lane DRAM block/swap device isolating one dead DDR4 x8 chip");
MODULE_VERSION("0.2.1");

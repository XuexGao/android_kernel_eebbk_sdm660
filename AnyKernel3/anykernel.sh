### AnyKernel3 Ramdisk Mod Script
## osm0sis @ xda-developers
## 针对步步高 S5（sdm660 / H7000 / Linux 4.4）的配置

### AnyKernel setup
# global properties
properties() { '
kernel.string=H7000 4.4.302 (BPF backport)
do.devicecheck=0
do.modules=0
do.systemless=1
do.cleanup=1
do.cleanuponabort=0
device.name1=H7000
device.name2=
device.name3=
device.name4=
device.name5=
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; } # end properties


### AnyKernel install
## boot files attributes
boot_attributes() {
set_perm_recursive 0 0 755 644 $RAMDISK/*;
set_perm_recursive 0 0 750 750 $RAMDISK/init* $RAMDISK/sbin;
} # end attributes

# boot shell variables
# BLOCK=auto 让 AK3 自己从 fstab/by-name 里找 boot 分区，
# 不硬编码 /dev/block/platform/... 的路径 —— 该路径随基线版本会变。
BLOCK=auto;
# S5 是 A-only 机型，没有 _a/_b 槽位
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;
NO_MAGISK_CHECK=1;

# import functions/variables and setup patching - see for reference (DO NOT REMOVE)
. tools/ak3-core.sh;

# boot install
# split_boot 会解出 ramdisk 以便 ak3-core 处理（保留原 ramdisk 内容），
# 再用 flash_boot 只替换内核并重新打包 —— 不做 ramdisk 内容的额外改写。
split_boot;

flash_boot;
## end boot install

### AnyKernel3 Ramdisk Mod Script
## osm0sis @ xda-developers
## H7000 (步步高 S5, sdm660, Linux 4.4.153) —— lineage-19.1-bakasu

### AnyKernel setup
# global properties
properties() { '
kernel.string=H7000 4.4.153 (lineage-19.1-bakasu)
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
# BLOCK=auto: 让 AK3 按 boot 分区名在 /dev/block/by-name 等处自动探测，
# 不硬编码具体平台路径。
BLOCK=auto;
# H7000 是 A-only 机型，没有 A/B 槽位。
IS_SLOT_DEVICE=0;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=auto;
# 本内核自带 BakaSU，不需要 AK3 再去探测/修补 Magisk。
NO_MAGISK_CHECK=1;

# import functions/variables and setup patching - see for reference (DO NOT REMOVE)
. tools/ak3-core.sh;

# boot install
# H7000 的 boot.img 没有 ramdisk（ramdisk_size=0），内核区是
# gzip(Image) + 拼接的 DTB，即 Image.gz-dtb。
# 用 split_boot 只解包原 boot，再用 flash_boot 把本 zip 的 Image.gz-dtb
# 作为 kernel 重新打包（magiskboot repack 会沿用原 boot 的 header/cmdline），
# 不做 ramdisk 的额外改写。
split_boot;

flash_boot;
## end boot install

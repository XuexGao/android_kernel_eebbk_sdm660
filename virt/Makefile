obj-y	+= lib/
# 说明：不在这里加 obj-$(CONFIG_KVM) += kvm/
# arm64 的 arch/arm64/kvm/Makefile 已经把 virt/kvm/ 下的文件（kvm_main.o、
# coalesced_mmio.o、eventfd.o、vfio.o、irqchip.o、arm/vgic/*.o 等）直接用
# $(KVM)/xxx.o 的形式列进 kvm-objs，最终汇进 arch/arm64/kvm/kvm.o。
# 若这里再让 kbuild 进 virt/kvm/ 目录，它会去找 virt/kvm/built-in.o，
# 而那个目录根本不产出它（文件都被别处引用走了），链接会失败：
#   ../scripts/Makefile.build:44: ../virt/kvm/Makefile: No such file or directory

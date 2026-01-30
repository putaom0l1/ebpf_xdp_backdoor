# 最简单可靠的 Makefile
CC = clang
LD = gcc

all: blackdoor_simple.o loader_blackdoor

# 编译 BPF 程序
blackdoor_simple.o: xdp_blackdoor_s1mple.c
	$(CC) -target bpf -Wall -O2 -g -c $< -o $@

# 编译用户态程序
loader_blackdoor: loader_blackdoor.c
	$(LD) -o $@ $< -lbpf

# 一键测试（需要手动发送特殊 UDP 数据包）
test: all
	@echo "=== HACKED_BY_PUTAO ==="
	@sudo ./loader_blackdoor ens33 &


clean:
	rm -f blackdoor_simple.o loader_blackdoor
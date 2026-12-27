# TinyFlow Makefile
#
#   make                      使用系统 cc 编译 (动态链接, 便于开发调试)
#   make static CC=x86_64-linux-musl-gcc       musl 静态编译
#   make test                 运行单元测试 (SHA-256 / HMAC / 参数解析)
#   ./build.sh                自动下载 musl 交叉工具链并编译 amd64 + arm64
#
CC      ?= cc
STRIP   ?= strip
VERSION := 1.1.0
TARGET  ?= tinyflow
SRC     := src/tinyflow.c

WARN    := -Wall -Wextra -Wno-unused-parameter
CFLAGS  ?= -Os
CFLAGS  += -std=gnu99 $(WARN) -ffunction-sections -fdata-sections \
           -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-stack-protector \
           -fomit-frame-pointer -D_FORTIFY_SOURCE=0
LDFLAGS += -Wl,--gc-sections -Wl,--build-id=none -Wl,-z,norelro -Wl,--hash-style=gnu

.PHONY: all static test clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

static: $(SRC)
	$(CC) $(CFLAGS) -fno-pie -static -no-pie -o $(TARGET) $< $(LDFLAGS) -s
	$(STRIP) --strip-all -R .comment -R .note $(TARGET) 2>/dev/null || true

test: tests/unit_test.c $(SRC)
	$(CC) -std=gnu99 -O1 -Wall -Wno-unused-function -o tests/unit_test tests/unit_test.c
	./tests/unit_test

clean:
	rm -f tinyflow tests/unit_test

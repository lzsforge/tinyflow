#!/bin/sh
# TinyFlow 静态交叉编译脚本
#
# 用法:
#   ./build.sh                 编译 amd64 和 arm64
#   ./build.sh amd64           只编译 amd64
#   TC_DIR=/opt/musl ./build.sh   指定工具链存放目录
#
# 若 PATH 中已存在 x86_64-linux-musl-gcc / aarch64-linux-musl-gcc 则直接使用,
# 否则自动从 https://musl.cc 下载对应交叉工具链 (各约 100 MB, 仅首次).
# 产物输出到 dist/tinyflow-linux-<arch>, 同时生成 SHA256SUMS.
set -eu

cd "$(dirname "$0")"
ROOT=$(pwd)
TC_DIR=${TC_DIR:-$ROOT/.cache/tc}
MIRROR=${MUSL_MIRROR:-https://musl.cc}
OUT=$ROOT/dist
ARCHS=${*:-amd64 arm64}

triple() {
    case "$1" in
        amd64|x86_64)  echo x86_64-linux-musl ;;
        arm64|aarch64) echo aarch64-linux-musl ;;
        *) echo "不支持的架构: $1 (可选 amd64 arm64)" >&2; exit 1 ;;
    esac
}

find_cc() {
    t=$1
    if command -v "$t-gcc" >/dev/null 2>&1; then
        command -v "$t-gcc"; return
    fi
    if [ ! -x "$TC_DIR/$t-cross/bin/$t-gcc" ]; then
        echo ">> 下载工具链 $t-cross ..." >&2
        mkdir -p "$TC_DIR"
        if command -v curl >/dev/null 2>&1; then
            curl -fL --retry 3 "$MIRROR/$t-cross.tgz" | tar xz -C "$TC_DIR"
        else
            wget -O- "$MIRROR/$t-cross.tgz" | tar xz -C "$TC_DIR"
        fi
    fi
    echo "$TC_DIR/$t-cross/bin/$t-gcc"
}

mkdir -p "$OUT"
for a in $ARCHS; do
    t=$(triple "$a")
    case "$a" in x86_64) a=amd64 ;; aarch64) a=arm64 ;; esac
    cc=$(find_cc "$t")
    strip=$(dirname "$cc")/$t-strip
    [ -x "$strip" ] || strip=strip
    echo ">> 编译 linux/$a ($cc)"
    make -s static CC="$cc" STRIP="$strip" TARGET="$OUT/tinyflow-linux-$a"
    ls -l "$OUT/tinyflow-linux-$a"
done

cd "$OUT"
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum tinyflow-linux-* > SHA256SUMS
    cat SHA256SUMS
fi

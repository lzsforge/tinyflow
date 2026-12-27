#!/bin/sh
# TinyFlow 资源占用测试 (本机回环)
#
# 用法: tests/resource_test.sh [可执行文件] [每项时长秒]
#   默认可执行文件 ./dist/tinyflow-linux-amd64, 每项 10 秒
#
# 读取 /proc/<pid>/status|stat|io|fd 统计:
#   VmRSS/VmHWM (常驻内存/峰值), CPU 时间, 上下文切换次数, 磁盘写入, 打开的文件
set -u
BIN=${1:-./dist/tinyflow-linux-amd64}
DUR=${2:-10}
PORT=${PORT:-19700}
KEY=resource-test-key
HZ=$(getconf CLK_TCK)
LOG=$(mktemp -d)
trap 'rm -rf "$LOG"; kill $SP 2>/dev/null' EXIT

[ -x "$BIN" ] || { echo "找不到可执行文件 $BIN"; exit 1; }

st() { awk -v k="$2:" '$1==k {print $2}' /proc/$1/status; }
cpu_ticks() { awk '{print $14+$15}' /proc/$1/stat; }
ctx() { awk '/^voluntary_ctxt_switches|^nonvoluntary_ctxt_switches/ {s+=$2} END {print s}' /proc/$1/status; }
wbytes() { awk '/^write_bytes/ {print $2}' /proc/$1/io; }
# 排除 0/1/2 (标准输入输出, 本脚本把它们重定向到了日志文件)
files() { ls -l /proc/$1/fd 2>/dev/null | awk 'NR>1 && $9+0 > 2 && $NF ~ /^\// && $NF !~ /^\/dev\// {n++} END {print n+0}'; }

echo "## TinyFlow 资源占用测试"
echo
echo "- 可执行文件: \`$BIN\` ($(wc -c < "$BIN") 字节)"
echo "- 内核: $(uname -sr), CPU: $(awk -F': ' '/model name/ {print $2; exit}' /proc/cpuinfo), 核数 $(nproc)"
echo "- 每项测试时长: ${DUR} 秒, 本机回环 127.0.0.1"
echo

"$BIN" -s -k "$KEY" -p "$PORT" -q --max-sessions 4 > "$LOG/srv.log" 2>&1 &
SP=$!
sleep 0.5

# 空闲服务端
c0=$(cpu_ticks $SP); x0=$(ctx $SP)
sleep "$DUR"
c1=$(cpu_ticks $SP); x1=$(ctx $SP)
echo "### 1. 服务端空闲 ${DUR} 秒"
echo
echo "| 指标 | 数值 |"
echo "|---|---|"
echo "| VmRSS (常驻内存) | $(st $SP VmRSS) KB |"
echo "| VmSize (虚拟内存) | $(st $SP VmSize) KB |"
echo "| 线程数 | $(st $SP Threads) |"
echo "| CPU 时间 | $(( (c1 - c0) * 1000 / HZ )) ms |"
echo "| 上下文切换 (唤醒次数) | $((x1 - x0)) |"
echo

run_case() {
    name=$1; shift
    "$BIN" -c 127.0.0.1 -p "$PORT" -k "$KEY" -q -t "$DUR" "$@" > "$LOG/cli.out" 2>&1 &
    CP=$!
    sleep 0.3
    sc0=$(cpu_ticks $SP); cc0=$(cpu_ticks $CP); sx0=$(ctx $SP); cx0=$(ctx $CP)
    shwm=0; chwm=0
    t0=$(date +%s%N)
    while kill -0 $CP 2>/dev/null; do
        sc1=$(cpu_ticks $SP); cc1=$(cpu_ticks $CP 2>/dev/null || echo "$cc1"); t1=$(date +%s%N)
        sx1=$(ctx $SP); cx1=$(ctx $CP 2>/dev/null || echo "$cx1")
        h=$(st $SP VmHWM); [ "${h:-0}" -gt "$shwm" ] && shwm=$h
        h=$(st $CP VmHWM 2>/dev/null); [ "${h:-0}" -gt "$chwm" ] && chwm=$h
        cw=$(wbytes $CP 2>/dev/null || echo "$cw"); cf=$(files $CP 2>/dev/null || echo "$cf")
        sleep 0.5
    done
    wait $CP
    el=$(( (t1 - t0) / 1000000 ))
    [ "$el" -gt 0 ] || el=1
    speed=$(grep -E "上行|下行" "$LOG/cli.out" | sed 's/^/  /')
    echo "### $name"
    echo
    echo "参数: \`$*\`"
    echo
    echo '```'
    grep -E "上行|下行" "$LOG/cli.out"
    echo '```'
    echo
    echo "| 指标 | 服务端 | 客户端 |"
    echo "|---|---|---|"
    echo "| 峰值内存 VmHWM | ${shwm} KB | ${chwm} KB |"
    echo "| CPU 占用 (单核百分比) | $(( (sc1 - sc0) * 100000 / HZ / el )).$(( (sc1 - sc0) * 1000000 / HZ / el % 10 ))% | $(( (cc1 - cc0) * 100000 / HZ / el )).$(( (cc1 - cc0) * 1000000 / HZ / el % 10 ))% |"
    echo "| 每秒上下文切换 | $(( (sx1 - sx0) * 1000 / el )) | $(( (cx1 - cx0) * 1000 / el )) |"
    echo "| 磁盘写入 write_bytes | $(wbytes $SP) B | ${cw} B |"
    echo "| 打开的普通文件 | $(files $SP) | ${cf} |"
    echo
}

run_case "2. 全双工 限速上下行各 100 Mbit/s" -m duplex -u 100M -d 100M
run_case "3. 单向上传 限速 10 Mbit/s (低速, 检验空转)" -m up -u 10M
run_case "4. 双向同时传输 不限速 (回环满速)" -m bidir
run_case "5. 双向同时传输 16 并发 x 2 方向 = 32 条数据连接, 总带宽 1 Gbit/s" -m bidir -P 16 -r 1G

echo "### 6. 限制虚拟内存 8 MB 运行 (ulimit -v 8192)"
echo
echo '```'
( ulimit -v 8192; "$BIN" -c 127.0.0.1 -p "$PORT" -k "$KEY" -q -t 2 -m duplex -P 4 ) 2>&1 | grep -E "上行|下行|原因|tinyflow"
echo '```'
echo

kill -INT $SP; wait $SP 2>/dev/null
echo "服务端退出码: $?"

#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
img=$(cat IMAGE)
case "$(docker info --format '{{.Architecture}}')" in
aarch64|arm64) arch=arm64;;
amd64|x86_64) arch=amd64;;
*) exit 2;;
esac
out=$(mktemp -d "$PWD/run.XXXXXXXX")
trap 'rm -f "$out/probe"' EXIT
echo "Results in $out"
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$out/probe" bench.go
docker image inspect "$img" >/dev/null 2>&1 || docker pull "$img"
{ echo "$img"; docker info --format '{{.OperatingSystem}} {{.Architecture}} {{.NCPU}} vCPU'; go version; } > "$out/system.txt"
echo "PIN=${PIN:-0}" >> "$out/system.txt"
docker run -e "PIN=${PIN:-0}" --network none --rm --memory=768m --pids-limit=120 --mount "type=bind,src=$out/probe,dst=/probe,readonly" --entrypoint sh "$img" -ec '
 nginx -v
 uname -rm >&2
 test "$(getconf CLK_TCK)" = "100"
 mir4ge-init >/dev/null
 if [ "$PIN" = 1 ]; then exec taskset -c 2-7 /probe; fi
 exec /probe
' > "$out/data.ndjson" 2>"$out/run.log" || { tail -18 "$out/run.log"; exit 1; }
tail -3 "$out/run.log"

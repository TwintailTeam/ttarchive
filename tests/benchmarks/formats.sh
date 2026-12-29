#!/usr/bin/env bash

set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="${1:-$ROOT/target/bench-formats}"
TTAR="$ROOT/target/release/examples/ttar"

mkdir -p "$WORK" || exit 1
echo "building the ttar example"
(cd "$ROOT" && cargo build --release --example ttar >/dev/null) || exit 1

have() { command -v "$1" >/dev/null 2>&1; }
sz() { stat -c%s "$1" 2>/dev/null || echo 0; }

CORPUS="$WORK/corpus"
if [ ! -d "$CORPUS" ]; then
    echo "building the corpus"
    mkdir -p "$CORPUS"
    for i in 1 2 3 4 5 6; do cp -r "$ROOT/src" "$CORPUS/copy$i"; done
    head -c 12000000 /dev/urandom > "$CORPUS/noise.bin"
    for i in $(seq 1 300); do printf 'the quick brown fox jumps over the lazy dog %s\n' "$i"; done > "$CORPUS/text.txt"
    for i in $(seq 1 400); do cat "$CORPUS/text.txt"; done > "$CORPUS/text-big.txt"
fi

INPUT=$(du -sb "$CORPUS" | cut -f1)
FILES=$(find "$CORPUS" -type f | wc -l)

RUN_SECS=0
RUN_PEAK=0
run() {
    local start end pid peak=0 hwm
    start=${EPOCHREALTIME/./}
    "$@" >/dev/null 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        hwm=$(awk '/VmHWM/{print $2}' "/proc/$pid/status" 2>/dev/null)
        [ -n "$hwm" ] && [ "$hwm" -gt "$peak" ] 2>/dev/null && peak=$hwm
    done
    wait "$pid" 2>/dev/null
    end=${EPOCHREALTIME/./}
    RUN_SECS=$(awk -v a="$start" -v b="$end" 'BEGIN{printf "%.2f", (b-a)/1000000}')
    RUN_PEAK=$((peak / 1024))
}

human() { numfmt --to=iec --format='%.1f' "$1" 2>/dev/null || echo "$1"; }
rate() { awk -v b="$1" -v s="$2" 'BEGIN{ if (s+0 == 0) printf "-"; else printf "%.0f", (b/1048576)/s }'; }
pct() { awk -v a="$1" -v b="$2" 'BEGIN{ printf "%.1f", 100*a/b }'; }

FORMATS=(tar tar.gz tar.bz2 tar.xz tar.zst tar.lz4 tar.lzma tar.lz tar.Z zip zip+store zip+bzip2 zip+deflate64 zip+lzma zip+xz zip+zstd zip+ppmd 7z 7z+store 7z+deflate 7z+deflate64 7z+bzip2 7z+lzma 7z+ppmd 7z+bcj 7z+delta)
declare -A TOOL=(
    [tar]="tar:" [tar.gz]="tar:-z" [tar.bz2]="tar:-j" [tar.xz]="tar:-J" [tar.zst]="tar:--zstd"
    [tar.lz4]="tar:--use-compress-program=lz4"
    [tar.lzma]="tar:--lzma" [tar.lz]="tar:--lzip" [tar.Z]="tar:-Z"
    [zip]="zip:" [zip+store]="zip:" [zip+bzip2]="zip:" [zip+ppmd]="7z:"
    [zip+deflate64]="7z:" [zip+lzma]="7z:" [zip+xz]="7z:" [zip+zstd]="bsdtar:"
    [7z]="7z:" [7z+store]="7z:" [7z+deflate]="7z:" [7z+bzip2]="7z:" [7z+ppmd]="7z:"
    [7z+deflate64]="7z:" [7z+lzma]="7z:" [7z+bcj]="7z:" [7z+delta]="7z:"
)
declare -A CONTAINER=( [zip+store]="zip" [zip+bzip2]="zip" [zip+ppmd]="zip" [zip+deflate64]="zip" [zip+lzma]="zip" [zip+xz]="zip" [zip+zstd]="zip" [7z+deflate64]="7z" [7z+lzma]="7z" [7z+bcj]="7z" [7z+delta]="7z" [7z+store]="7z" [7z+deflate]="7z" [7z+bzip2]="7z" [7z+ppmd]="7z" )
declare -A METHOD=( [zip+store]="store" [zip+bzip2]="bzip2" [zip+ppmd]="ppmd" [zip+deflate64]="deflate64" [zip+lzma]="lzma" [zip+xz]="xz" [zip+zstd]="zstd" [7z+deflate64]="deflate64" [7z+lzma]="lzma" [7z+store]="store" [7z+deflate]="deflate" [7z+bzip2]="bzip2" [7z+ppmd]="ppmd" )
declare -A FILTER=( [7z+bcj]="x86" [7z+delta]="delta:4" )
declare -A READONLY=( [tar.Z]="1" )

arc() { echo "$WORK/$2-${1//+/_}.${CONTAINER[$1]:-$1}"; }

ours_create() {
    local fmt=$1 out=$2; shift 2
    if [ -n "${METHOD[$fmt]:-}" ]; then
        run "$TTAR" create "$out" "$CORPUS" --method "${METHOD[$fmt]}" "$@"
    elif [ -n "${FILTER[$fmt]:-}" ]; then
        run "$TTAR" create "$out" "$CORPUS" --filter "${FILTER[$fmt]}" "$@"
    else
        run "$TTAR" create "$out" "$CORPUS" "$@"
    fi
}

theirs_create() {
    local fmt=$1 theirs=$2 entry tool flag
    entry="${TOOL[$fmt]}"; tool="${entry%%:*}"; flag="${entry#*:}"
    case "$fmt" in
        zip+store)  run zip -q -r -y -Z store "$theirs" "$CORPUS" ;;
        zip+bzip2)  run zip -q -r -y -Z bzip2 "$theirs" "$CORPUS" ;;
        zip+ppmd)   run 7z a -tzip -mm=PPMd -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        zip+deflate64) run 7z a -tzip -mm=Deflate64 -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        zip+lzma)   run 7z a -tzip -mm=LZMA -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        zip+xz)     run 7z a -tzip -mm=XZ -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        zip+zstd)   run bsdtar --format zip --options zip:compression=zstd -cf "$theirs" -C "$CORPUS" . ;;
        7z+deflate64) run 7z a -t7z -m0=Deflate64 -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+lzma)    run 7z a -t7z -m0=LZMA -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+bcj)     run 7z a -t7z -m0=BCJ -m1=LZMA2 -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+delta)   run 7z a -t7z -m0=Delta:4 -m1=LZMA2 -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+store)   run 7z a -t7z -m0=Copy -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+deflate) run 7z a -t7z -m0=Deflate -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+bzip2)   run 7z a -t7z -m0=BZip2 -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        7z+ppmd)    run 7z a -t7z -m0=PPMd -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
        *)
            case "$tool" in
                tar) if [ -n "$flag" ]; then run tar "$flag" -cf "$theirs" -C "$CORPUS" .; else run tar -cf "$theirs" -C "$CORPUS" .; fi ;;
                zip) run zip -q -r -y "$theirs" "$CORPUS" ;;
                7z)  run 7z a -bso0 -bsp0 -snl "$theirs" "$CORPUS" ;;
            esac
            ;;
    esac
}

tool_extract() {
    local fmt=$1 src=$2 dest=$3 entry tool
    entry="${TOOL[$fmt]}"; tool="${entry%%:*}"
    case "$tool" in
        tar)
            case "$fmt" in
                tar.lz4) run tar --use-compress-program=lz4 -xf "$src" -C "$dest" ;;
                *)       run tar -xf "$src" -C "$dest" ;;
            esac
            ;;
        bsdtar) run bsdtar -xf "$src" -C "$dest" ;;
        zip) run unzip -qq -o "$src" -d "$dest" ;;
        7z)  run 7z x -y -bso0 -bsp0 -snl "$src" "-o$dest" ;;
    esac
}

echo
echo "corpus: $(human "$INPUT") in $FILES files, at $(nproc 2>/dev/null || echo '?') cores"
echo "COMPLIANCE — each tool reads what we write, and we read what it writes"
printf '%-14s | %-8s | %-18s | %-18s | %s\n' format tool "they read ours" "we read theirs" "verdict"
printf '%s\n' "--------------------------------------------------------------------------------------"

COMPLIANCE_FAILURES=0

trees_match() {
    diff -r --no-dereference "$1" "$2" >/dev/null 2>&1
}

for fmt in "${FORMATS[@]}"; do
    entry="${TOOL[$fmt]}"; tool="${entry%%:*}"
    if ! have "$tool"; then
        printf '%-14s | %-8s | %-18s | %-18s | %s\n' ".$fmt" "$tool" "-" "-" "tool not installed"
        continue
    fi

    ours=$(arc "$fmt" c-ours); theirs=$(arc "$fmt" c-theirs)
    rm -f "$ours" "$theirs"
    rm -rf "$WORK/c-from-ours" "$WORK/c-from-theirs"
    mkdir -p "$WORK/c-from-ours" "$WORK/c-from-theirs"

    theirs_create "$fmt" "$theirs"
    if [ ! -s "$theirs" ]; then
        printf '%-14s | %-8s | %-18s | %-18s | %s\n' ".$fmt" "$tool" "-" "-" "$tool cannot create it here"
        rm -rf "$WORK/c-from-ours" "$WORK/c-from-theirs"; rm -f "$ours" "$theirs"
        continue
    fi

    if [ -n "${READONLY[$fmt]:-}" ]; then
        they_ok="n/a (read only)"
    else
        ours_create "$fmt" "$ours"
        tool_extract "$fmt" "$ours" "$WORK/c-from-ours"
        theirs_read=$?
        mine="$WORK/c-from-ours$CORPUS"
        [ -d "$mine" ] || mine="$WORK/c-from-ours/$(basename "$CORPUS")"
        [ -d "$mine" ] || mine="$WORK/c-from-ours"
        they_ok="no  (exit $theirs_read)"
        [ "$theirs_read" -eq 0 ] && trees_match "$CORPUS" "$mine" && they_ok="yes, trees match"
    fi

    run "$TTAR" extract "$theirs" "$WORK/c-from-theirs"
    ours_read=$?
    yours="$WORK/c-from-theirs$CORPUS"
    [ -d "$yours" ] || yours="$WORK/c-from-theirs/$(basename "$CORPUS")"
    [ -d "$yours" ] || yours="$WORK/c-from-theirs"
    we_ok="no  (exit $ours_read)"
    [ "$ours_read" -eq 0 ] && trees_match "$CORPUS" "$yours" && we_ok="yes, trees match"

    verdict="PASS"
    case "$they_ok$we_ok" in *no*) verdict="FAIL"; COMPLIANCE_FAILURES=$((COMPLIANCE_FAILURES + 1)) ;; esac

    printf '%-14s | %-8s | %-18s | %-18s | %s\n' ".$fmt" "$tool" "$they_ok" "$we_ok" "$verdict"
    rm -rf "$WORK/c-from-ours" "$WORK/c-from-theirs"
    rm -f "$ours" "$theirs"
done

printf '\n  %s\n' "compliance failures: $COMPLIANCE_FAILURES"

echo
echo "ENCRYPTION — 7-Zip reads what we encrypt, and we read what it encrypts"
printf '%-14s | %-10s | %-18s | %-18s | %s\n' format scheme "7z reads ours" "we read theirs" "verdict"
printf '%s\n' "--------------------------------------------------------------------------------------"

for spec in "zip:aes256:-mem=AES256" "zip:aes192:-mem=AES192" "zip:aes128:-mem=AES128" "zip:zipcrypto:-mem=ZipCrypto" "7z:aes256:"; do
    container="${spec%%:*}"; rest="${spec#*:}"; scheme="${rest%%:*}"; tflag="${rest#*:}"
    if ! have 7z; then
        printf '%-14s | %-10s | %-18s | %-18s | %s\n' ".$container" "$scheme" "-" "-" "7z not installed"
        continue
    fi

    ours="$WORK/e-ours-$scheme.$container"; theirs="$WORK/e-theirs-$scheme.$container"
    rm -f "$ours" "$theirs"
    rm -rf "$WORK/e-from-ours" "$WORK/e-from-theirs"
    mkdir -p "$WORK/e-from-ours" "$WORK/e-from-theirs"

    run "$TTAR" create "$ours" "$CORPUS" --encryption "$scheme" --password pw
    if [ "$container" = zip ]; then
        run 7z a -tzip -ppw $tflag -bso0 -bsp0 -snl "$theirs" "$CORPUS"
    else
        run 7z a -t7z -ppw -mhe=on -bso0 -bsp0 -snl "$theirs" "$CORPUS"
    fi

    run 7z x -y -ppw -bso0 -bsp0 -snl "$ours" "-o$WORK/e-from-ours"
    theirs_read=$?
    run "$TTAR" extract "$theirs" "$WORK/e-from-theirs" --password pw
    ours_read=$?

    mine="$WORK/e-from-ours$CORPUS"; [ -d "$mine" ] || mine="$WORK/e-from-ours/$(basename "$CORPUS")"
    yours="$WORK/e-from-theirs$CORPUS"; [ -d "$yours" ] || yours="$WORK/e-from-theirs/$(basename "$CORPUS")"

    they_ok="no  (exit $theirs_read)"; we_ok="no  (exit $ours_read)"
    [ "$theirs_read" -eq 0 ] && trees_match "$CORPUS" "$mine" && they_ok="yes, trees match"
    [ "$ours_read" -eq 0 ] && trees_match "$CORPUS" "$yours" && we_ok="yes, trees match"

    verdict="PASS"
    case "$they_ok$we_ok" in *no*) verdict="FAIL"; COMPLIANCE_FAILURES=$((COMPLIANCE_FAILURES + 1)) ;; esac
    printf '%-14s | %-10s | %-18s | %-18s | %s\n' ".$container" "$scheme" "$they_ok" "$we_ok" "$verdict"
    rm -rf "$WORK/e-from-ours" "$WORK/e-from-theirs"; rm -f "$ours" "$theirs"
done

echo
echo "VOLUMES — split archives, read back by us and by 7-Zip"
printf '%-14s | %10s | %7s | %-18s | %s\n' format "piece" "pieces" "we read ours" "7z reads ours"
printf '%s\n' "---------------------------------------------------------------------------"

for container in zip 7z; do
    vdir="$WORK/vol-$container"; rm -rf "$vdir"; mkdir -p "$vdir"
    ours="$vdir/v.$container"
    rm -rf "$WORK/v-out"; mkdir -p "$WORK/v-out"
    run "$TTAR" create "$ours" "$CORPUS" --volume-size 4194304
    pieces=$(find "$vdir" -type f | wc -l)

    run "$TTAR" extract "$ours" "$WORK/v-out"
    ours_read=$?
    mine="$WORK/v-out$CORPUS"; [ -d "$mine" ] || mine="$WORK/v-out/$(basename "$CORPUS")"
    we_ok="no  (exit $ours_read)"
    [ "$ours_read" -eq 0 ] && trees_match "$CORPUS" "$mine" && we_ok="yes, trees match"

    they_ok="-"
    if have 7z; then
        rm -rf "$WORK/v-7z"; mkdir -p "$WORK/v-7z"
        if [ -f "$ours" ]; then first="$ours"; else first=$(find "$vdir" -type f | sort | head -1); fi
        run 7z x -y -bso0 -bsp0 -snl "$first" "-o$WORK/v-7z"
        t=$?
        theirs="$WORK/v-7z$CORPUS"; [ -d "$theirs" ] || theirs="$WORK/v-7z/$(basename "$CORPUS")"
        they_ok="no  (exit $t)"
        [ "$t" -eq 0 ] && trees_match "$CORPUS" "$theirs" && they_ok="yes, trees match"
        rm -rf "$WORK/v-7z"
    fi

    case "$we_ok$they_ok" in *no*) COMPLIANCE_FAILURES=$((COMPLIANCE_FAILURES + 1)) ;; esac
    printf '%-14s | %10s | %7s | %-18s | %s\n' ".$container" "4.0M" "$pieces" "$we_ok" "$they_ok"
    rm -rf "$WORK/v-out" "$vdir"
done

if [ -n "${COMPLIANCE_ONLY:-}" ]; then
    echo
    echo "work kept in $WORK"
    exit $(( COMPLIANCE_FAILURES > 0 ))
fi

echo
echo "CREATION"
printf '%-14s | %8s %8s %8s %7s | %8s %8s %8s\n' format time peak size ratio "tool" "time" "size"
printf '%s\n' "------------------------------------------------------------------------------------"

for fmt in "${FORMATS[@]}"; do
    entry="${TOOL[$fmt]}"; tool="${entry%%:*}"
    ours=$(arc "$fmt" ours); theirs=$(arc "$fmt" theirs)
    rm -f "$ours" "$theirs"

    if [ -n "${READONLY[$fmt]:-}" ]; then
        o_secs="-"; o_peak=0; o_size=0
    else
        ours_create "$fmt" "$ours"
        o_secs=$RUN_SECS; o_peak=$RUN_PEAK; o_size=$(sz "$ours")
    fi

    if have "$tool"; then
        theirs_create "$fmt" "$theirs"
        t_secs=$RUN_SECS; t_size=$(sz "$theirs")
    else
        t_secs="-"; t_size=0
    fi

    printf '%-14s | %7ss %6sMB %8s %6s%% | %8s %7ss %8s\n' \
        ".$fmt" "$o_secs" "$o_peak" "$([ "$o_size" -gt 0 ] && human "$o_size" || echo '-')" \
        "$([ "$o_size" -gt 0 ] && pct "$o_size" "$INPUT" || echo '-')" \
        "$tool" "$t_secs" "$([ "$t_size" -gt 0 ] && human "$t_size" || echo '-')"
done

echo
echo "EXTRACTION"
printf '%-14s | %8s %8s %9s | %8s %8s\n' format time peak "MB/s" "tool" "time"
printf '%s\n' "----------------------------------------------------------------"

for fmt in "${FORMATS[@]}"; do
    entry="${TOOL[$fmt]}"; tool="${entry%%:*}"
    ours=$(arc "$fmt" ours); theirs=$(arc "$fmt" theirs)

    if [ -s "$ours" ]; then
        rm -rf "$WORK/o-out"; mkdir -p "$WORK/o-out"
        run "$TTAR" extract "$ours" "$WORK/o-out"
        o_secs=$RUN_SECS; o_peak=$RUN_PEAK
    else
        o_secs="-"; o_peak=0
    fi

    rm -rf "$WORK/t-out"; mkdir -p "$WORK/t-out"
    if have "$tool" && [ -s "$theirs" ]; then
        tool_extract "$fmt" "$theirs" "$WORK/t-out"
        t_secs=$RUN_SECS
    else
        t_secs="-"
    fi

    printf '%-14s | %7ss %6sMB %9s | %8s %7ss\n' ".$fmt" "$o_secs" "$o_peak" \
        "$([ "$o_secs" != "-" ] && rate "$INPUT" "$o_secs" || echo '-')" "$tool" "$t_secs"
done

echo
echo "COMPRESSION LEVELS (ours)"
printf '%-14s | %23s | %23s | %23s\n' format "fast" "default" "best"
printf '%s\n' "-------------------------------------------------------------------------------------------"

for fmt in "${FORMATS[@]}"; do
    [ -n "${READONLY[$fmt]:-}" ] && continue
    [ "$fmt" = tar ] && continue
    printf '%-14s |' ".$fmt"
    for level in fast default best; do
        out=$(arc "$fmt" "lvl-$level"); rm -f "$out"
        ours_create "$fmt" "$out" --level "$level"
        printf ' %8s %6s%% %6ss |' "$(human "$(sz "$out")")" "$(pct "$(sz "$out")" "$INPUT")" "$RUN_SECS"
        rm -f "$out"
    done
    printf '\n'
done

echo "SPARSE FILES"
SPARSE="$WORK/sparse"; rm -rf "$SPARSE"; mkdir -p "$SPARSE"
python3 - "$SPARSE/holes.bin" <<'PY'
import sys
with open(sys.argv[1], 'wb') as f:
    f.write(b'head')
    f.seek(64 * 1024 * 1024)
    f.write(b'tail')
PY
rm -f "$WORK/dense.tar" "$WORK/sparse.tar" "$WORK/gnu-sparse.tar"
run "$TTAR" create "$WORK/dense.tar" "$SPARSE"
printf '  %-22s %10s\n' "ours, no --sparse" "$(human "$(sz "$WORK/dense.tar")")"
run "$TTAR" create "$WORK/sparse.tar" "$SPARSE" --sparse
printf '  %-22s %10s  in %ss\n' "ours, --sparse" "$(human "$(sz "$WORK/sparse.tar")")" "$RUN_SECS"
if have tar; then
    run tar --sparse -cf "$WORK/gnu-sparse.tar" -C "$SPARSE" .
    printf '  %-22s %10s  in %ss\n' "GNU tar --sparse" "$(human "$(sz "$WORK/gnu-sparse.tar")")" "$RUN_SECS"
fi

echo
echo "work kept in $WORK"
[ "$COMPLIANCE_FAILURES" -eq 0 ] || echo "COMPLIANCE FAILED in $COMPLIANCE_FAILURES case(s)"
exit $(( COMPLIANCE_FAILURES > 0 ))

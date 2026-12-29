#!/bin/bash
set -e
name=emain
export STEPLIB="CBC.SCCNCMP"
export prefix_CLIB_PREFIX="CBC"
export _C89_CCMODE=1
export _C99_CCMODE=1
export _Ccc_CCMODE=1
export _CC_CCMODE=1
export _CXX_CCMODE=1
export _C89_CCMODE=1
export _CC_EXTRA_ARGS=1
export _CXX_EXTRA_ARGS=1
export _C89_EXTRA_ARGS=1
p1="-Wc,arch(8),target(zOSV2R3),list,source,lp64,gonum,asm,float(ieee)"
p1="-Wc,arch(8),target(zOSV2R3),gonum,float(ieee)"
p2="-Wc,DLL -D_XOPEN_SOURCE_EXTENDED -D_POSIX_THREADS"
p2="        -D_XOPEN_SOURCE_EXTENDED -D_POSIX_THREADS"
p2="-Wc,DLL,test       -D_XOPEN_SOURCE_EXTENDED=1 -DQUIET "
p3="-qexportall "
p3=" "
p5="                           -I.                            "
p6=""
p7="-Wc,ASM,ASMLIB(//'SYS1.MACLIB') "
p7=" "
p8="-Wc,LIST(c.lst),SOURCE,NOWARN64 -Wa,LIST,RENT"
p8="-Wc,LIST(c.lst),SOURCE          -Wa,LIST,RENT"
p8="                 "
p8="-Wc,LIST(c.lst),SOURCE,SHOWINC"
p8="-Wc,LIST(c.lst),SOURCE,SHOWINC,XREF,INFO(PAR,USE)     "
p9="                 "
time xlc  $p1 $p2 $p3     $p5     $p7 $p8          -c $name.c -o $name.o
l1="-Wl,LIST,MAP,DLL,XREF  -q64"
l1="-Wl,LIST,MAP,DLL,XREF      "
bind=" -I/usr/lib/GSKCMS31.x -I/usr/lib/GSKSSL.x "
bind="   /usr/lib/GSKCMS31.x   /usr/lib/GSKSSL.x ./ccp.x  "
time /bin/xlc $name.o  -o $name     ${bind}           $l1    1>bind.lst

#!/bin/bash
set -e
name=mqget
export  _BPX_SHAREAS=YES
export STEPLIB="CBC.SCCNCMP"
export prefix_CLIB_PREFIX="CBC"
p8="-Wc,LIST(c.lst),SOURCE,NOWARN64 -Wa,LIST,RENT"
p8="                 "
p8="-Wc,LIST(c.lst),SOURCE,SHOWINC                        "
p8="-Wc,LIST(c.lst),SOURCE,SHOWINC,XREF,INFO(PAR,USE)     "
p8="-Wc,LIST(c.lst),SOURCE,SHOWINC,XREF                   "

p1="-Wc,arch(8),target(zOSV2R3),list,source,lp64,gonum,asm,float(ieee)"
p1="-Wc,arch(8),target(zOSV2R3),gonum,float(ieee)"
p2="-Wc,DLL -D_XOPEN_SOURCE_EXTENDED -D_POSIX_THREADS"
p2="        -D_XOPEN_SOURCE_EXTENDED -D_POSIX_THREADS"
p2="-Wc,test       -D_XOPEN_SOURCE_EXTENDED=1 -DQUIET  -I'/usr/include' "
p3="-qexportall "
p3="-Wc,EXPORTALL "
p5="                           -I.                            "
p6=""
p7="-Wc,ASM,ASMLIB(//'SYS1.MACLIB') "
 p7="-Wc,langlvl(LONGLONG),DEBUG"
time xlc++  $p1 $p2 $p3     $p5     $p7 $p8 -I"//'MQCD94.SCSQC370'"       -c $name.C -o $name.o
l1="-Wl,LIST,MAP,DLL,XREF  -q64"
l1="-Wl,DLL     "
l1="-Wl,DYNAM=DLL,DLL        "
l1="-Wl,LIST,MAP,DLL,XREF,DYNAM=DLL  "
l1="-Wl,LIST=NO,MAP,XREF=NO,DYNAM=DLL  "
l1="-Wl,MAP,DLL,XREF=NO,DYNAM=DLL                     "
l1="-Wl,LIST,MAP,XREF=NO "
bind=" -I/usr/lib/GSKCMS31.x -I/usr/lib/GSKSSL.x "
bind="   /usr/lib/GSKCMS31.x   /usr/lib/GSKSSL.x ./mqstuff.x  "
bind="   /usr/lib/GSKCMS31.x   /usr/lib/GSKSSL.x              "
echo "Bind"
time /bin/xlc++  $name.o  -o ${name}        ${bind}                                      $l1    1>ccp.bind.list
dbgld mmmm
#ime /bin/xlc $name.o  -o ${name}.so   ${bind}               $l1    1>bind.lst
rm CEE*
exit
#rm ccp.bind.list
export _C89_CCMODE=1
export _C99_CCMODE=1
export _Ccc_CCMODE=1
export _CC_CCMODE=1
export _CXX_CCMODE=1
export _C89_CCMODE=1
export _CC_EXTRA_ARGS=1
export _CXX_EXTRA_ARGS=1
export _C89_EXTRA_ARGS=1

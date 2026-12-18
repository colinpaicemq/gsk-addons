name=dd
name=main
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
# lp64 ilp32

export _C89_CCMODE=1
p1="-Wc,arch(8),target(zOSV2R3),list,source,ilp32,gonum"
p5="                           -I.  -I/usr/include                 "
p7=" "
p8="-Wc,LIST(d.lst),SOURCE,NOWARN64,XREF,debug(FORMAT(DWARF))"
p8="-Wc,SOURCE,NOWARN64,XREF,debug(FORMAT(DWARF))"
p8="-Wc,SOURCE,XREF,XPLINK"
p9="-v -qlist=d.lst -qsource                            "

/bin/xlclang  $p1 $p5 $p7  $p8 $p9   -c $name.c -o $name.o

l1="-Wl,LIST,MAP,XREF,LP32 "
bind=" /usr/lib/GSKCMS31.x /usr/lib/GSKSSL.x "
/bin/xlclang  $name.o ${bind} -o ${name} -V   $l1    1>a

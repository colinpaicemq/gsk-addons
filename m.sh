export GSK_TRACE_FILE=/tmp/gsktrace
export GSK_TRACE=0xFF
#/mqget MQPA BRAMS  -x
./mqget MQPA BRAMSI
#/mqget MQPA   AMSE -x
#/mqget MQPA BRAMSE
#/mqget MQPA BRAMSE
gsktrace /tmp/gsktrace > trace

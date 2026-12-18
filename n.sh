export GSK_TRACE_FILE=/tmp/gsktrace
export GSK_TRACE=0xFF
./mqget MQPA BRAMSE
gsktrace /tmp/gsktrace > trace

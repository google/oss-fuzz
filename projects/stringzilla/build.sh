#!/bin/bash -eu
$CC $CFLAGS -c $SRC/stringzilla_fuzzer.c -Iinclude -Ic -o fuzzer.o
$CC $CFLAGS $LIB_FUZZING_ENGINE fuzzer.o -o $OUT/stringzilla_fuzzer

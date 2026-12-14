#!/bin/bash -eu
$CC $CFLAGS -c tinyexpr.c -o tinyexpr.o
$CC $CFLAGS -c $SRC/tinyexpr_fuzzer.c -I. -o fuzzer.o
$CC $CFLAGS $LIB_FUZZING_ENGINE fuzzer.o tinyexpr.o -lm -o $OUT/tinyexpr_fuzzer

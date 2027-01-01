#!/bin/bash -eu
# Google OSS-Fuzz build script for CAISSA SDK (CAISSA-4096 + Strict SIV + CAISSA-512)
$CC $CFLAGS -std=gnu99 -I. fuzz_aead.c -o "$OUT/fuzz_aead" $LIB_FUZZING_ENGINE

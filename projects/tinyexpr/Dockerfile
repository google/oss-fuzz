FROM gcr.io/oss-fuzz-base/base-builder
RUN git clone --depth 1 https://github.com/codeplea/tinyexpr.git tinyexpr
WORKDIR tinyexpr
COPY build.sh tinyexpr_fuzzer.c $SRC/

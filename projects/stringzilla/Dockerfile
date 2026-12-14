FROM gcr.io/oss-fuzz-base/base-builder
RUN git clone --depth 1 https://github.com/ashvardanian/StringZilla.git stringzilla
WORKDIR stringzilla
COPY build.sh stringzilla_fuzzer.c $SRC/

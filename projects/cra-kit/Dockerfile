FROM gcr.io/oss-fuzz-base/base-builder
RUN git clone --depth 1 https://github.com/kdsmith18542/cra-kit.git cra-kit
WORKDIR cra-kit
COPY build.sh $SRC/

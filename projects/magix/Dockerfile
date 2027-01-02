# OSS-Fuzz builder image for Magix fuzz targets (ADR-111).
# Image builder OSS-Fuzz cho fuzz target Magix (ADR-111).
FROM gcr.io/oss-fuzz-base/base-builder-rust
# Clone the repository at build time (OSS-Fuzz requires a public repository).
# Clone repository lúc build (OSS-Fuzz yêu cầu repository public).
RUN git clone --depth 1 https://github.com/magicom-mgc/magix-runtime.git $SRC/magix-runtime
WORKDIR $SRC/magix-runtime
COPY build.sh $SRC/

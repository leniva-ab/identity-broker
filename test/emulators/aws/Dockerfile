# AWS publishes no prebuilt image; this follows the vendor's Docker guide. Only LTS/latest is
# downloadable, so the package is pinned by checksum: a new upstream build fails the build loudly.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:61651abb4788ccd16a5b9425e6f0827798b9750ec9d038b2e8c23181972edcfa
ARG SHA_ARM64=40a2ae4b5fd7f5b9de6d2cd83abd79ee665c51b6c09bcdb89050474ecf29dc66
ARG SHA_AMD64=f76f2eabf0be967fb6a3456b08a9e37f9e3c24b51eadff3a0f77a418194c562a
RUN set -eu; \
    case "$(uname -m)" in aarch64) a=aarch64; s=$SHA_ARM64;; x86_64) a=x86_64; s=$SHA_AMD64;; *) exit 1;; esac; \
    curl -fsSL -o /tmp/e.rpm "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$a.rpm"; \
    echo "$s  /tmp/e.rpm" | sha256sum -c -; \
    rpm -i /tmp/e.rpm; rm /tmp/e.rpm; \
    mkdir -p /home/emulator; chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator EMULATOR_BIND_ADDRESS=0.0.0.0 EMULATOR_TELEMETRY=off
ENTRYPOINT ["aws-emulator"]

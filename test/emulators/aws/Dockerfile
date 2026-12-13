# AWS publishes no prebuilt image; this follows the vendor's Docker guide. Only LTS/latest is
# downloadable, so the package is pinned by checksum: a new upstream build fails the build loudly.
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal@sha256:61651abb4788ccd16a5b9425e6f0827798b9750ec9d038b2e8c23181972edcfa
ARG SHA_ARM64=74c99abce561126c79cbe42bf72ac736d0714956b70357e939f7fb6daff66141
ARG SHA_AMD64=9349370041e31f49086040566f7add692fb920843d26b6e6d8dd1b1e0af91448
RUN set -eu; \
    case "$(uname -m)" in aarch64) a=aarch64; s=$SHA_ARM64;; x86_64) a=x86_64; s=$SHA_AMD64;; *) exit 1;; esac; \
    curl -fsSL -o /tmp/e.rpm "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$a.rpm"; \
    echo "$s  /tmp/e.rpm" | sha256sum -c -; \
    rpm -i /tmp/e.rpm; rm /tmp/e.rpm; \
    mkdir -p /home/emulator; chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator EMULATOR_BIND_ADDRESS=0.0.0.0 EMULATOR_TELEMETRY=off
ENTRYPOINT ["aws-emulator"]

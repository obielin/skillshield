# SkillShield as a container image, for CI systems and machines without Python.
#
#   docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-dev/skillshield scan .
#
# The scan runs offline: the image needs no network access.

FROM python:3.13-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.13-slim
LABEL org.opencontainers.image.title="SkillShield" \
      org.opencontainers.image.description="Security scanner for AI agent skills and MCP servers" \
      org.opencontainers.image.source="https://github.com/skillshield-dev/skillshield" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels \
    && useradd --create-home --uid 10001 scanner
USER scanner
WORKDIR /scan
ENTRYPOINT ["skillshield"]
CMD ["scan", "."]

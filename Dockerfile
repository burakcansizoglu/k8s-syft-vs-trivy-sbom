ARG BASE=python:3.14-slim-trixie@sha256:fdf871d39d588d384e803adde1436664fd3edef1edee65e75385d6336ab6f55b
FROM ${BASE} AS build
WORKDIR /work
COPY build.txt requirements.txt ./
RUN python -m pip install --disable-pip-version-check --no-cache-dir \
    --only-binary=:all: --require-hashes -r build.txt \
 && python -c "import roman, tomli_w; print(tomli_w.dumps(dict(order=roman.fromRoman('XLII'))))" > order.toml
RUN python -m pip install --disable-pip-version-check --no-cache-dir \
    --only-binary=:all: --require-hashes --target /runtime -r requirements.txt

FROM ${BASE}
WORKDIR /app
COPY --from=build /runtime/ /app/vendor/
COPY --from=build /work/order.toml .
COPY orders.py .
ENV PYTHONPATH=/app/vendor PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
RUN --network=none python orders.py
CMD ["python", "orders.py"]

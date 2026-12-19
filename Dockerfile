# Raaz anchor / member image. Multi-stage: build with GCC 13 (C++23), ship only the binary and its two libraries.
FROM ubuntu:24.04 AS build
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      g++ cmake make pkg-config libsodium-dev libsqlite3-dev ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY CMakeLists.txt ./
COPY src ./src
COPY tests ./tests
COPY tor_test.cpp ./
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j --target raaz test_core \
 && ./build/test_core

FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libsodium23 libsqlite3-0 curl && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data raaz && mkdir -p /data && chown raaz /data
COPY --from=build /src/build/raaz /usr/local/bin/raaz
USER raaz
VOLUME /data
EXPOSE 7777 9100
HEALTHCHECK --interval=30s --timeout=3s CMD curl -fs http://127.0.0.1:9100/healthz || exit 1
ENTRYPOINT ["raaz", "--dir", "/data"]
CMD ["daemon", "--port", "7777", "--no-beacon", "--interval", "30", "--metrics-port", "9100", "--metrics-addr", "0.0.0.0"]

FROM rust:1.77-slim-buster AS chef

# We only pay the installation cost once, 
# it will be cached from the second build onwards
RUN cargo install cargo-chef 
WORKDIR /wd

FROM chef AS planner

COPY ./Cargo.lock ./Cargo.lock
COPY ./Cargo.toml ./Cargo.toml
COPY ./src ./src
COPY ./mockdata ./mockdata

RUN cargo chef prepare  --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /wd/recipe.json recipe.json

# Build dependencies - this is the caching Docker layer!
RUN cargo chef cook --release --recipe-path recipe.json

# Build application
COPY ./Cargo.lock ./Cargo.lock
COPY ./Cargo.toml ./Cargo.toml
COPY ./src ./src
COPY ./mockdata ./mockdata

RUN cargo build --release

# to create an user in non-interactive way and make app avaliable only for this user, we have to insert "bin/false"
# instead of "bin/bash", so the user will be created but without the access to the shell. Furthermore, by doing so
# we prevent the launch of the app as "root", cause if you don't specify an "USER", docker will start the app as
# "root" and this means that it will be access to all that is inside the app (this is an useful "hardening" way for
# a cointainer, even if inside the "scratch" container no one can do anything)
RUN useradd -m -s /bin/false appuser

FROM scratch
# FROM debian:buster-slim

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /wd/mockdata /mockdata

COPY --from=builder /wd/target/release/app /

# below commands are needed to have C libraries available in scratch container, because
# Rust executable needs them when built as a dynamic executable
COPY --from=builder /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/libgcc_s.so.1
COPY --from=builder /lib/x86_64-linux-gnu/libpthread.so.0 /lib/x86_64-linux-gnu/libpthread.so.0
COPY --from=builder /lib/x86_64-linux-gnu/libm.so.6 /lib/x86_64-linux-gnu/libm.so.6
COPY --from=builder /lib/x86_64-linux-gnu/libdl.so.2 /lib/x86_64-linux-gnu/libdl.so.2
COPY --from=builder /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libc.so.6
COPY --from=builder /lib/x86_64-linux-gnu/librt.so.1 /lib/x86_64-linux-gnu/librt.so.1
COPY --from=builder /lib64/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2
# below two lines are needed to make works the dns resolution in kubernetes
COPY --from=builder /lib/x86_64-linux-gnu/libnss* /lib/x86_64-linux-gnu
COPY --from=builder /lib/x86_64-linux-gnu/libresolv* /lib/x86_64-linux-gnu
# below command is for copy all the directory: try to uncomment in case of connection problems or other
# problems that are not related to the application. If you uncomment this, you have to comment above lines
# relative to the same directory /lib/x86_64-linux-gnu/
# COPY --from=builder /lib/x86_64-linux-gnu/* /lib/x86_64-linux-gnu/

USER appuser

CMD ["./app"]

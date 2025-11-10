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

RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder

COPY --from=planner /wd/recipe.json recipe.json

# Build dependencies - this is the caching Docker layer!
# below 2 commands is for build a static executable
RUN rustup target add x86_64-unknown-linux-gnu
RUN cargo chef cook --release --target x86_64-unknown-linux-gnu --recipe-path recipe.json

# Build application
COPY ./Cargo.lock ./Cargo.lock
COPY ./Cargo.toml ./Cargo.toml
COPY ./src ./src
COPY ./mockdata ./mockdata

# below command is for build a static executable
RUN cargo build --release --target=x86_64-unknown-linux-gnu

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

# below command is for build a static executable
COPY --from=builder /wd/target/x86_64-unknown-linux-gnu/release/app /

USER appuser

CMD ["./app"]

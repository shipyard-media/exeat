FROM alpine:3.20 AS build
RUN apk add --no-cache gcc musl-dev
COPY exeat-forward.c /src/exeat-forward.c
RUN gcc -O2 -static -s -o /exeat-forward /src/exeat-forward.c

FROM alpine:3.20
COPY --from=build /exeat-forward /exeat-forward
# Root inside this container so it can bind DNS and read the mounted proxy
# socket. It is not the agent. Capabilities are dropped at `docker run`.
ENTRYPOINT ["/exeat-forward"]

# 单镜像同时包含 server / agent（同一二进制 sentinel 的子命令）
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/sentinel .

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/sentinel /usr/local/bin/sentinel
COPY config.yaml /etc/sentinel/config.yaml
EXPOSE 8080
ENTRYPOINT ["sentinel"]
CMD ["server", "--listen", ":8080", "--data", "/data"]

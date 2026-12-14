# the build context is a directory holding only the static binary:
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o <context>/sigillite ./cmd/sigillite
FROM scratch
COPY --chmod=0555 sigillite /sigillite
USER 65534:65534
ENTRYPOINT ["/sigillite"]
CMD ["serve", "--config", "/etc/sigillite/config.json"]

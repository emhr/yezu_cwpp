FROM golang:1.25 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY core core
COPY wire wire
COPY server server
RUN CGO_ENABLED=0 go build -o /yezu-server ./server
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /yezu-server /yezu-server
ENTRYPOINT ["/yezu-server"]

.PHONY: build test fmt clean image

build:
	go build -trimpath -o bin/shipgate ./cmd/shipgate

test:
	go vet ./...
	go test ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin dist

image:
	docker build -t shipgate:dev --build-arg VERSION=dev .

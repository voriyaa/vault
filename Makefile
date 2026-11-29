BINARY := vault
BIN_DIR := bin
PKG := ./cmd/vault

# CGO не нужен: так бинарник получается статическим и собирается под любую
# из поддерживаемых систем без установки компилятора C.
export CGO_ENABLED := 0

.PHONY: build run test vet fmt release clean

build:
	go build -trimpath -o $(BIN_DIR)/$(BINARY) $(PKG)

run:
	go run $(PKG)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -l -w cmd internal

# Сборка под все поддерживаемые системы, нужна для передачи проекта.
release:
	GOOS=linux   GOARCH=amd64 go build -trimpath -o $(BIN_DIR)/$(BINARY)-linux-amd64 $(PKG)
	GOOS=linux   GOARCH=arm64 go build -trimpath -o $(BIN_DIR)/$(BINARY)-linux-arm64 $(PKG)
	GOOS=darwin  GOARCH=amd64 go build -trimpath -o $(BIN_DIR)/$(BINARY)-darwin-amd64 $(PKG)
	GOOS=darwin  GOARCH=arm64 go build -trimpath -o $(BIN_DIR)/$(BINARY)-darwin-arm64 $(PKG)
	GOOS=windows GOARCH=amd64 go build -trimpath -o $(BIN_DIR)/$(BINARY)-windows-amd64.exe $(PKG)

clean:
	rm -rf $(BIN_DIR)

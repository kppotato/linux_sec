BIN_DIR := bin
APP := linux_Sentinel_Sec
LDFLAGS := -s -w -trimpath

.PHONY: build build-linux build-windows test vet clean demo fixtures

build:
	go build -o $(BIN_DIR)/$(APP) .

build-linux:
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(APP)_linux_amd64 .
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(APP)_linux_arm64 .

build-windows:
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(APP).exe .

test:
	go test ./...
	go vet ./...

fixtures:
	go run ./tools/genfixture -preset all -out ./testdata/fixtures

# 单机 CLI 演示：生成模拟失陷主机并输出终端/JSON/Markdown 报告
demo:
	go run ./tools/genfixture -preset host -out ./testdata/fixture-root
	go run . scan --root ./testdata/fixture-root --config config.yaml --no-color \
		--json ./testdata/demo-report.json --md ./testdata/demo-report.md

clean:
	rm -rf $(BIN_DIR)

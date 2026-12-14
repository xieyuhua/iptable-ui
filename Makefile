# 便捷命令。多平台发布包请用 ./build.sh

BINARY   := firewall-ui
GOOS     ?= linux
GOARCH   ?= amd64
VERSION  ?= $(shell date +%Y%m%d)

.PHONY: all web build release clean dev

all: build

web:
	cd web && npm install && npm run build

# 当前目标平台单二进制
build: web
	GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(BINARY) .
	@echo "已生成 $(BINARY) (GOOS=$(GOOS) GOARCH=$(GOARCH) version=$(VERSION))"

# 全平台发布包
release:
	VERSION=$(VERSION) ./build.sh

clean:
	rm -rf web/dist $(BINARY) dist

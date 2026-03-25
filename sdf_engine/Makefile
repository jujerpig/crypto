CC      ?= gcc
OPENSSL_DIR := $(abspath ../openssl)
BUILD_DIR := build

CFLAGS  := -fPIC -Wall -Wextra -g \
           -I$(OPENSSL_DIR)/include \
           -Iinclude

LDFLAGS := -shared \
           -L$(OPENSSL_DIR) \
           -Wl,-rpath,$(OPENSSL_DIR) \
           -lcrypto

TARGET  := $(BUILD_DIR)/sdf_engine.so
SRCS    := src/engine_main.c \
           src/sm3_impl.c    \
           src/sm4_impl.c    \
           src/sdf_stub.c
OBJS    := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS))

TEST_BIN  := $(BUILD_DIR)/test_engine
TEST_SRCS := test/test_engine.c
TEST_OBJS := $(BUILD_DIR)/test_engine.o
TEST_LDFLAGS := -L$(OPENSSL_DIR) -Wl,-rpath,$(OPENSSL_DIR) -lcrypto -ldl

.PHONY: all clean test

all: $(TARGET) $(TEST_BIN)

# 确保 build 目录存在
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# 构建对象文件到 build 目录
$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# 构建共享库
$(TARGET): $(OBJS) | $(BUILD_DIR)
	$(CC) $(LDFLAGS) -o $@ $^

# 测试程序对象
$(BUILD_DIR)/test_engine.o: test/test_engine.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# 构建测试程序
$(TEST_BIN): $(TEST_OBJS) $(TARGET)
	$(CC) $(TEST_OBJS) $(TEST_LDFLAGS) -o $@

# 运行测试
test: $(TARGET) $(TEST_BIN)
	./$(TEST_BIN) $(abspath $(TARGET))

clean:
	rm -rf $(BUILD_DIR)
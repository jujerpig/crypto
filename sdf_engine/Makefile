CC      ?= gcc
OPENSSL_DIR := $(abspath ../openssl)
BUILD_DIR := build

CFLAGS  := -fPIC -Wall -Wextra -g \
           -I$(OPENSSL_DIR)/include \
           -Iinclude

# Engine: no hard dependency on libcrypto.
#   OpenSSL symbols are provided by the loading process at runtime.
#   -Wl,--allow-shlib-undefined lets the link succeed with unresolved
#   OpenSSL refs; they resolve from libcrypto already in the process.
#   -ldl is needed for dlopen/dlsym in sdf_loader.c.
LDFLAGS := -shared \
           -Wl,--allow-shlib-undefined \
           -ldl

TARGET  := $(BUILD_DIR)/sdf_engine.so
SRCS    := src/engine_main.c \
           src/sm3_impl.c    \
           src/sm4_impl.c    \
           src/ossl_shim.c   \
           src/sdf_loader.c
OBJS    := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRCS))

# Stub SDF shared library – built separately for testing only.
# The engine itself never links against it; the test passes its path
# via the SDF_LIB_PATH ctrl command so the engine can dlopen it.
SDF_STUB_LIB := $(BUILD_DIR)/libsdf_stub.so
SDF_STUB_OBJ := $(BUILD_DIR)/sdf_stub.o

TEST_BIN  := $(BUILD_DIR)/test_engine
TEST_SRCS := test/test_engine.c
TEST_OBJS := $(BUILD_DIR)/test_engine.o
TEST_LDFLAGS := -L$(OPENSSL_DIR) -Wl,-rpath,$(OPENSSL_DIR) -lcrypto -ldl

.PHONY: all clean test

all: $(TARGET) $(SDF_STUB_LIB) $(TEST_BIN)

# 确保 build 目录存在
$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

# 构建对象文件到 build 目录
$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# 构建测试程序对象
$(BUILD_DIR)/test_engine.o: test/test_engine.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# 构建 engine 共享库（无 libcrypto 依赖）
$(TARGET): $(OBJS) | $(BUILD_DIR)
	$(CC) $(LDFLAGS) -o $@ $^

# 构建 SDF stub 共享库（仅测试用）
$(SDF_STUB_LIB): $(SDF_STUB_OBJ) | $(BUILD_DIR)
	$(CC) -shared -o $@ $^

# 构建测试程序（链接 libcrypto，因为测试程序直接调用 OpenSSL API）
$(TEST_BIN): $(TEST_OBJS) $(TARGET) $(SDF_STUB_LIB)
	$(CC) $(TEST_OBJS) $(TEST_LDFLAGS) -o $@

# 运行测试：将 engine .so 路径和 SDF stub 路径都传给测试程序
test: $(TARGET) $(TEST_BIN) $(SDF_STUB_LIB)
	./$(TEST_BIN) $(abspath $(TARGET)) $(abspath $(SDF_STUB_LIB))

clean:
	rm -rf $(BUILD_DIR)

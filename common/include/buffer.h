#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <memory.h>

typedef struct BufferData {
    uint8_t *buffer;
    uint32_t size;
} BufferData;

class HeapBuffer {
    public:
        HeapBuffer(uint32_t size) : mSize(size), mBuffer(new uint8_t[size]) {};
        
        ~HeapBuffer() {
            if (mBuffer != NULL) {
                delete[] mBuffer;
            }
        }

        HeapBuffer(const HeapBuffer &other) {
            mSize = other.mSize;
            if (other.mBuffer != NULL) {
                memcpy(mBuffer, other.mBuffer, other.mSize);
            }
        }
        
        HeapBuffer(HeapBuffer &&other) : mSize(other.mSize),  mBuffer(other.mBuffer) {
            other.mSize = 0;
            other.mBuffer = NULL;
        }
        
        uint32_t getSize() {
            return mSize;
        }
        
        BufferData release() {
            BufferData out = {.buffer = mBuffer, .size = mSize};
            mBuffer = NULL;
            mSize = 0;
            return out;
        }

        BufferData copy(uint32_t size) {

        }

    protected:
        uint8_t *mBuffer;
        uint32_t mSize;
};
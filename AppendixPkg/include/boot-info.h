#pragma once

#include <stdint.h>

typedef struct
{
    uint64_t framebuffer_address;
    uint64_t framebuffer_size;

    uint32_t screen_width;
    uint32_t screen_height;
    uint32_t pixels_per_scanline;
    uint32_t pixel_format;
} BootInfo;

/*
 * Copyright (C) 2009 Kay Sievers <kay@vrfy.org>
 * Copyright (c) 2009 Filippo Argiolas <filippo.argiolas@gmail.com>
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details:
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <getopt.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <linux/version.h>
#include <linux/videodev2.h>

#include "build.h"
#include "options.h"
#include "util.h"
#include "utf8.h"

/* the capabilities that older kernel headers do not define yet, with the values of newer ones */
#ifndef V4L2_CAP_VIDEO_M2M_MPLANE
#define V4L2_CAP_VIDEO_M2M_MPLANE       0x00004000
#endif
#ifndef V4L2_CAP_VIDEO_M2M
#define V4L2_CAP_VIDEO_M2M              0x00008000
#endif
#ifndef V4L2_CAP_SDR_CAPTURE
#define V4L2_CAP_SDR_CAPTURE            0x00100000
#endif
#ifndef V4L2_CAP_EXT_PIX_FORMAT
#define V4L2_CAP_EXT_PIX_FORMAT         0x00200000
#endif
#ifndef V4L2_CAP_SDR_OUTPUT
#define V4L2_CAP_SDR_OUTPUT             0x00400000
#endif
#ifndef V4L2_CAP_META_CAPTURE
#define V4L2_CAP_META_CAPTURE           0x00800000
#endif
#ifndef V4L2_CAP_EDID
#define V4L2_CAP_EDID                   0x02000000
#endif
#ifndef V4L2_CAP_META_OUTPUT
#define V4L2_CAP_META_OUTPUT            0x08000000
#endif
#ifndef V4L2_CAP_TOUCH
#define V4L2_CAP_TOUCH                  0x10000000
#endif
#ifndef V4L2_CAP_IO_MC
#define V4L2_CAP_IO_MC                  0x20000000
#endif

static const struct {
        uint32_t flag;
        const char *name;
} capabilities_table[] = {
        { V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_VIDEO_CAPTURE_MPLANE, "capture"              },
        { V4L2_CAP_VIDEO_OUTPUT | V4L2_CAP_VIDEO_OUTPUT_MPLANE,   "video_output"         },
        { V4L2_CAP_VIDEO_OVERLAY,                                 "video_overlay"        },
        { V4L2_CAP_VBI_CAPTURE,                                   "vbi_capture"          },
        { V4L2_CAP_VBI_OUTPUT,                                    "vbi_output"           },
        { V4L2_CAP_SLICED_VBI_CAPTURE,                            "sliced_vbi_capture"   },
        { V4L2_CAP_SLICED_VBI_OUTPUT,                             "sliced_vbi_output"    },
        { V4L2_CAP_RDS_CAPTURE,                                   "rds_capture"          },
        { V4L2_CAP_VIDEO_OUTPUT_OVERLAY,                          "video_output_overlay" },
        { V4L2_CAP_HW_FREQ_SEEK,                                  "hw_freq_seek"         },
        { V4L2_CAP_RDS_OUTPUT,                                    "rds_output"           },
        { V4L2_CAP_VIDEO_M2M | V4L2_CAP_VIDEO_M2M_MPLANE,         "video_m2m"            },
        { V4L2_CAP_VIDEO_CAPTURE_MPLANE |
          V4L2_CAP_VIDEO_OUTPUT_MPLANE |
          V4L2_CAP_VIDEO_M2M_MPLANE,                              "mplane"               },
        { V4L2_CAP_AUDIO,                                         "audio"                },
        { V4L2_CAP_TUNER,                                         "tuner"                },
        { V4L2_CAP_RADIO,                                         "radio"                },
        { V4L2_CAP_MODULATOR,                                     "modulator"            },
        { V4L2_CAP_SDR_CAPTURE,                                   "sdr_capture"          },
        { V4L2_CAP_EXT_PIX_FORMAT,                                "ext_pix_format"       },
        { V4L2_CAP_SDR_OUTPUT,                                    "sdr_output"           },
        { V4L2_CAP_META_CAPTURE,                                  "meta_capture"         },
        { V4L2_CAP_READWRITE,                                     "readwrite"            },
        { V4L2_CAP_EDID,                                          "edid"                 },
        { V4L2_CAP_STREAMING,                                     "streaming"            },
        { V4L2_CAP_META_OUTPUT,                                   "meta_output"          },
        { V4L2_CAP_TOUCH,                                         "touch"                },
        { V4L2_CAP_IO_MC,                                         "io_mc"                },
};

int main(int argc, char *argv[]) {
        static const struct option options[] = {
                { "help",     no_argument, NULL, 'h' },
                { "version",  no_argument, NULL, 'v' },
                {}
        };
        _cleanup_close_ int fd = -1;
        char *device;
        struct v4l2_capability v2cap;
        int c;

        /* like the other helpers; unlike systemd's mtd_probe and v4l_id, which do not set up logging */
        log_parse_environment();
        log_open();

        while ((c = getopt_long_log(argc, argv, "h", options)) >= 0)

                switch (c) {
                case 'h':
                        return help_print("DEVICE", "Identify Video4Linux devices.",
                                          "  -h --help    Show this help\n"
                                          "     --version Show package version\n");
                case 'v':
                        return version();
                case '?':
                        return EXIT_FAILURE;

                default:
                        assert_not_reached("Unhandled option");
                }

        if (argc - optind != 1) {
                log_error("Need exactly one DEVICE argument.");
                return EXIT_FAILURE;
        }

        device = argv[optind];

        fd = open(device, O_RDONLY|O_CLOEXEC|O_NOCTTY);
        if (fd < 0) {
                bool ignore = IN_SET(errno, ENODEV, ENXIO, ENOENT, ENOMEDIUM);
                log_full_errno(ignore ? LOG_DEBUG : LOG_WARNING, errno,
                               "Failed to open device node '%s'%s: %m",
                               device, ignore ? ", ignoring" : "");
                return ignore ? EXIT_SUCCESS : EXIT_FAILURE;
        }

        if (ioctl(fd, VIDIOC_QUERYCAP, &v2cap) == 0) {
                uint32_t capabilities;
                size_t i;

                printf("ID_V4L_VERSION=2\n");
                if (utf8_is_valid((char *)v2cap.card) && !string_has_cc((char *)v2cap.card, /* ok= */ NULL))
                        printf("ID_V4L_PRODUCT=%s\n", v2cap.card);
                printf("ID_V4L_CAPABILITIES=:");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,4,0)
                if (v2cap.capabilities & V4L2_CAP_DEVICE_CAPS)
                        capabilities = v2cap.device_caps;
                else
#endif
                        capabilities = v2cap.capabilities;

                for (i = 0; i < ELEMENTSOF(capabilities_table); i++)
                        if ((capabilities & capabilities_table[i].flag) > 0)
                                printf("%s:", capabilities_table[i].name);

                printf("\n");
        } else {
                /* Unlike systemd, which succeeds without output, fail if the device cannot be
                 * queried, so that IMPORT{program}="v4l_id ..." does not match then. */
                log_error_errno(errno, "Failed to query the capabilities of '%s': %m", device);
                return EXIT_FAILURE;
        }

        return 0;
}

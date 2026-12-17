/*
 * rdpvm.h - the C interface of rdpvm_ffi.dll: the console of a Hyper-V virtual machine, signed in as the current
 * Windows user. x64 Windows. ABI version 1. Written by hand; tests/header.rs checks it against the library.
 *
 * Audio playback (RDPVM_OPTION_AUDIO, rdpvm_audio, rdpvm_copy_audio) was added within ABI version 1: nothing that
 * was there changed. An older DLL has no rdpvm_copy_audio and refuses the option with RDPVM_E_ARGUMENT.
 *
 * Handles
 *   A handle is a number from rdpvm_new, never reused. 0 is never a handle. A stale or unknown one gives
 *   RDPVM_E_HANDLE, so use after free and double free are errors, not faults. One handle connects once: after a
 *   failed, cancelled or finished connection, free it and take a new one.
 *
 * Threads
 *   Every function may be called from any thread. Calls on one handle that reach the connection (poll, copy_frame,
 *   copy_audio, send_*, disconnect) run one at a time, in the order they arrive; a send or a copy therefore waits for a poll in
 *   progress, at most read_wait_ms when the server is quiet.
 *   rdpvm_interrupt never waits. It is how another thread stops a blocking rdpvm_connect or a poll loop.
 *   rdpvm_disconnect is safe while another thread polls or connects. That thread's call then returns RDPVM_E_STATE
 *   or RDPVM_E_CANCELLED; stop polling on any status but RDPVM_OK, or once RDPVM_UPDATE_ENDED is set.
 *   The connection is made on a thread of the library's own, with the credentials of the process, not of a thread
 *   that impersonates another user. Do not unload the DLL (FreeLibrary): its threads may still be running.
 *
 * Ownership
 *   The library never hands out a pointer to memory of its own. Every buffer is the caller's, and is used only
 *   during the call. Strings passed in are UTF-8, NUL-terminated, under 512 octets, and are copied.
 *
 * Errors
 *   After a status other than RDPVM_OK, rdpvm_last_error on the SAME thread gives the text. It holds statuses and
 *   fixed words: no password, no token, no key.
 */

#ifndef RDPVM_H
#define RDPVM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RDPVM_ABI_VERSION 1

/* Status. */
#define RDPVM_OK 0
#define RDPVM_E_ARGUMENT 1    /* a null pointer or a value out of range */
#define RDPVM_E_HANDLE 2      /* no such handle */
#define RDPVM_E_STATE 3       /* not connected, or the handle was already used */
#define RDPVM_E_CANCELLED 4   /* rdpvm_interrupt, or rdpvm_disconnect during a connect */
#define RDPVM_E_FAILED 5      /* the connection or the protocol */
#define RDPVM_E_SIZE 6        /* a buffer is too small, or the frame is not the size named */
#define RDPVM_E_PANIC 7       /* an internal error; free the handle */
#define RDPVM_E_CERTIFICATE 8 /* not the pinned certificate; nothing was authenticated */

/* rdpvm_options.flags */
#define RDPVM_OPTION_ENHANCED 0x1 /* the enhanced session instead of the basic console */
#define RDPVM_OPTION_AUDIO 0x2    /* audio playback, read with rdpvm_copy_audio; off without it */

/* rdpvm_audio.flags */
#define RDPVM_AUDIO_CHANNEL 0x1    /* the server has opened an audio channel */
#define RDPVM_AUDIO_NEGOTIATED 0x2 /* a format list has been agreed */

/* rdpvm_update.flags */
#define RDPVM_UPDATE_ENDED 0x1   /* the connection is over; stop polling */
#define RDPVM_UPDATE_RESIZED 0x2 /* width or height differ from the previous poll's */

/* rdpvm_send_scancode and rdpvm_send_unicode flags; no flag means key down. */
#define RDPVM_KEY_RELEASE 0x1
#define RDPVM_KEY_EXTENDED 0x2  /* scan codes only */
#define RDPVM_KEY_EXTENDED1 0x4 /* scan codes only: the PAUSE sequence */

/* rdpvm_send_mouse_button. X1 and X2 need a server that takes extended mouse events. */
#define RDPVM_BUTTON_LEFT 1
#define RDPVM_BUTTON_RIGHT 2
#define RDPVM_BUTTON_MIDDLE 3
#define RDPVM_BUTTON_X1 4
#define RDPVM_BUTTON_X2 5

/* The stage numbers given to the callback. */
#define RDPVM_STAGE_TCP_CONNECTED 1
#define RDPVM_STAGE_PRECONNECTION_SENT 2
#define RDPVM_STAGE_CERTIFICATE 3
#define RDPVM_STAGE_TLS_ESTABLISHED 4
#define RDPVM_STAGE_CREDSSP 5
#define RDPVM_STAGE_CREDSSP_COMPLETE 6
#define RDPVM_STAGE_CONNECTION_CONFIRMED 7
#define RDPVM_STAGE_BASIC_SETTINGS 8
#define RDPVM_STAGE_USER_ATTACHED 9
#define RDPVM_STAGE_CHANNELS_JOINED 10
#define RDPVM_STAGE_LICENSING 11
#define RDPVM_STAGE_LICENSING_COMPLETE 12
#define RDPVM_STAGE_DEMAND_ACTIVE 13
#define RDPVM_STAGE_ACTIVE 14

typedef uint64_t rdpvm_handle;

/*
 * Called on the thread inside rdpvm_connect or rdpvm_probe_certificate, once per stage. `text` is valid only
 * during the call. It may call rdpvm_interrupt. It must not throw or unwind.
 */
typedef void (*rdpvm_stage_fn)(void *user, uint32_t stage, const char *text);

/* Zero the structure, set struct_size = sizeof(rdpvm_options), then fill. A zero number means the default. */
typedef struct rdpvm_options {
    uint32_t struct_size;
    uint16_t port;         /* 2179 */
    uint16_t width;        /* 1024 */
    uint16_t height;       /* 768 */
    uint16_t reserved;     /* must be 0 */
    uint32_t flags;        /* RDPVM_OPTION_* */
    uint32_t timeout_ms;   /* 30000: the whole connect */
    uint32_t read_wait_ms; /* 10, at most 1000: how long a quiet poll waits */
    const char *host;      /* required */
    const char *vm_id;     /* required: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx */
    const char *pin_sha256; /* required by rdpvm_connect: 64 hex digits; ignored by the probe */
    const char *spn_host;  /* NULL: host */
} rdpvm_options;

typedef struct rdpvm_rect {
    uint32_t x;
    uint32_t y;
    uint32_t width;
    uint32_t height;
} rdpvm_rect;

typedef struct rdpvm_update {
    uint32_t flags;   /* RDPVM_UPDATE_* */
    uint32_t drawing; /* drawing events applied since the previous poll; the first poll includes those seen while
                         rdpvm_connect ran */
    uint32_t width;   /* the frame; 0 until the server has set a size */
    uint32_t height;
    uint32_t stride;  /* width * 4 */
    rdpvm_rect dirty; /* what changed since the previous poll; all 0 when nothing did */
} rdpvm_update;

/* What rdpvm_copy_audio wrote and what it left. The format members are those of the octets written; with none
 * written, those of the audio that waits, or all 0. */
typedef struct rdpvm_audio {
    uint32_t flags;           /* RDPVM_AUDIO_* */
    uint32_t length;          /* octets written to destination */
    uint32_t sample_rate;     /* samples per second of one channel */
    uint16_t channels;        /* interleaved */
    uint16_t bits_per_sample; /* of one sample of one channel */
    uint16_t format_tag;      /* 1: PCM (see rdpvm_copy_audio) */
    uint16_t block_align;     /* octets of one frame */
    uint32_t queued;          /* octets still waiting */
    uint64_t dropped;         /* octets dropped since the connect because copies came too seldom */
} rdpvm_audio;

#define RDPVM_STATIC_SIZE(type, size) typedef char rdpvm_size_of_##type[sizeof(type) == (size) ? 1 : -1]
RDPVM_STATIC_SIZE(rdpvm_options, 56);
RDPVM_STATIC_SIZE(rdpvm_rect, 16);
RDPVM_STATIC_SIZE(rdpvm_update, 36);
RDPVM_STATIC_SIZE(rdpvm_audio, 32);
#undef RDPVM_STATIC_SIZE

/* RDPVM_ABI_VERSION of the library loaded. Check it first. */
uint32_t rdpvm_abi_version(void);

/* A new handle, or 0 (rdpvm_last_error). */
rdpvm_handle rdpvm_new(void);

/* Disconnects if connected, then forgets the handle. Safe against calls running on other threads. */
int32_t rdpvm_free(rdpvm_handle handle);

/*
 * The SHA-256 of the certificate the server presents, as 64 hex digits and a NUL. The connection stops after the
 * TLS handshake: no credential is used. Show it to the user, or compare it with what was recorded, then pass it as
 * pin_sha256. The handle stays usable for rdpvm_connect. `capacity` is at least 65.
 */
int32_t rdpvm_probe_certificate(rdpvm_handle handle, const rdpvm_options *options, rdpvm_stage_fn callback,
                                void *user, char *fingerprint, size_t capacity);

/*
 * Blocks until the session is active, fails, times out or is cancelled. An SSPI call in progress is not
 * interrupted; a cancellation is seen when it returns. callback may be NULL.
 */
int32_t rdpvm_connect(rdpvm_handle handle, const rdpvm_options *options, rdpvm_stage_fn callback, void *user);

/*
 * Reads from the server once and applies what arrived, waiting at most read_wait_ms. Call it in a loop on a
 * thread of your own. On failure *update is all 0.
 */
int32_t rdpvm_poll(rdpvm_handle handle, rdpvm_update *update);

/*
 * Copies pixels into a buffer that holds a whole width x height frame: 32 bits per pixel B, G, R, A (A is always
 * 0xFF), top row first, `stride` >= width * 4 octets from row to row, length >= (height - 1) * stride + width * 4.
 * `rect` NULL copies everything; otherwise only that part is written, at its own place in the buffer.
 * width and height are those of the last poll; if the frame is no longer that size the status is RDPVM_E_SIZE and
 * nothing is written. The buffer is not written after the call returns.
 */
int32_t rdpvm_copy_frame(rdpvm_handle handle, uint32_t width, uint32_t height, const rdpvm_rect *rect,
                         uint8_t *destination, size_t length, uint32_t stride);

/*
 * Copies audio the server has sent, for a connection made with RDPVM_OPTION_AUDIO (RDPVM_E_STATE without): whole
 * frames of one format, oldest first, as many as fit in `capacity`; a change of format ends a copy. It does not
 * wait and does not read from the server: keep calling rdpvm_poll, and call this until length is 0.
 *
 * PCM is asked for, little-endian and interleaved. Only if the server lists no PCM at all is its own list accepted;
 * format_tag then names a codec and the octets are its data, which the library does not decode.
 *
 * The library queues at most 512 KiB or 60 blocks and drops the oldest beyond that (`dropped`). The server is told a
 * block was consumed when its last octet is copied out or it is dropped.
 *
 * `capacity` under one frame of the waiting audio gives RDPVM_E_SIZE, takes nothing and fills the format members.
 * destination NULL with capacity 0 is a question, not a copy: it takes nothing, returns RDPVM_OK and fills the flags,
 * `queued`, `dropped` and the format of the audio that waits (all 0 when none does). On any other failure *audio is
 * all 0. Only PCM whose block_align equals channels * bits_per_sample / 8 is asked for.
 */
int32_t rdpvm_copy_audio(rdpvm_handle handle, uint8_t *destination, size_t capacity, rdpvm_audio *audio);

/* Input. One fast-path PDU per call; the server does not acknowledge it. */
int32_t rdpvm_send_scancode(rdpvm_handle handle, uint8_t scancode, uint32_t flags);
/* One UTF-16 code unit; send both halves of a surrogate pair. */
int32_t rdpvm_send_unicode(rdpvm_handle handle, uint16_t code_unit, uint32_t flags);
/* x and y are desktop pixels from the top left. */
int32_t rdpvm_send_mouse_move(rdpvm_handle handle, uint16_t x, uint16_t y);
/* down: 0 releases, anything else presses. */
int32_t rdpvm_send_mouse_button(rdpvm_handle handle, uint32_t button, uint32_t down, uint16_t x, uint16_t y);
/*
 * delta in rotation units (a Windows notch is 120), positive or negative, at most 32767 either way.
 * horizontal (0 or not) needs a server that takes horizontal wheel events.
 */
int32_t rdpvm_send_mouse_wheel(rdpvm_handle handle, int32_t delta, uint32_t horizontal, uint16_t x, uint16_t y);

/*
 * Breaks the connection at once, from any thread, without telling the server. It does not block. Calls on the
 * handle then return RDPVM_E_CANCELLED, for good. A poll or copy that was running when it came returns
 * RDPVM_E_CANCELLED too, and what that call had taken (drawing counted, a dirty rectangle, audio) is lost: no later
 * read on the handle succeeds to report it. Free the handle afterwards.
 */
int32_t rdpvm_interrupt(rdpvm_handle handle);

/*
 * Tells the server (Disconnect Provider Ultimatum, close_notify) and closes. It does not log the guest session
 * off. It may wait for a poll in progress, and after 2 seconds cuts the socket; it then still waits for a security
 * call (SSPI) that is running, which cannot be interrupted and can take as long as a Kerberos timeout. During a
 * connect it cancels it. For a call that never waits use rdpvm_interrupt first.
 */
int32_t rdpvm_disconnect(rdpvm_handle handle);

/*
 * The text of this thread's last failure: copies what fits into `buffer` with a NUL, and returns the octets the
 * whole text needs, NUL included. buffer NULL with capacity 0 asks for the length.
 */
size_t rdpvm_last_error(char *buffer, size_t capacity);

#ifdef __cplusplus
}
#endif

#endif /* RDPVM_H */

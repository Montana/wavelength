"""Calls into macOS frameworks that have no command line tool."""
import ctypes


def load(framework):
    ctypes.CDLL("/System/Library/Frameworks/%s.framework/%s" % (framework, framework))


def send(target, name, *args, kinds=(), result=ctypes.c_void_p):
    """An Objective-C call. target: a class name as bytes, or an object. kinds: the C types of args."""
    objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
    objc.sel_registerName.restype, objc.sel_registerName.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
    objc.objc_getClass.restype, objc.objc_getClass.argtypes = ctypes.c_void_p, [ctypes.c_char_p]
    if isinstance(target, bytes):
        target = objc.objc_getClass(target)
    call = ctypes.CFUNCTYPE(result, ctypes.c_void_p, ctypes.c_void_p, *kinds)(("objc_msgSend", objc))
    return call(target, objc.sel_registerName(name), *args)


class Pool:
    """Frees what macOS hands out. Needed on every thread but the main one."""

    def __enter__(self):
        load("Foundation")
        self.pool = send(send(b"NSAutoreleasePool", b"alloc"), b"init")

    def __exit__(self, *_):
        send(self.pool, b"drain")


def wifi():
    """(interface, signal in dBm, noise in dBm, Mbit/s, band) of the current Wi-Fi connection, or None."""
    whole = ctypes.c_long
    with Pool():
        load("CoreWLAN")
        client = send(b"CWWiFiClient", b"sharedWiFiClient")
        card = client and send(client, b"interface")
        if not card:
            return None
        name = send(card, b"interfaceName")
        name = send(name, b"UTF8String", result=ctypes.c_char_p).decode() if name else ""
        signal, noise = send(card, b"rssiValue", result=whole), send(card, b"noiseMeasurement", result=whole)
        rate, channel = send(card, b"transmitRate", result=ctypes.c_double), send(card, b"wlanChannel")
        band = {1: "2.4 GHz", 2: "5 GHz", 3: "6 GHz"}.get(send(channel, b"channelBand", result=whole), "") if channel else ""
        return (name, signal, noise, rate, band) if signal and noise else None  # Zero means not connected.

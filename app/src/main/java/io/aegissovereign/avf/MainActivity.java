package io.aegissovereign.avf;

import android.app.Activity;
import android.content.Context;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private static final String TAG = "AEGIS_AVF";
    private static final String VM_NAME = "aegis_pqc_enclave";
    private static final long VSOCK_PORT = 50001L;

    private static final byte OP_PUBKEY = 0x01;
    private static final byte OP_VERIFY = 0x03;
    private static final byte OP_ATTEST = 0x07;
    private static final byte OP_QUIT = (byte) 0xFF;

    private TextView logView;
    private final Executor executor = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        logView = new TextView(this);
        logView.setPadding(48, 48, 48, 48);
        logView.setTextSize(13f);
        logView.setTypeface(Typeface.MONOSPACE);
        scroll.addView(logView);
        setContentView(scroll);

        appendLog("Running sealed freshness quote & verification...");
        executor.execute(this::bootAndAttest);
    }

    private void appendLog(String line) {
        Log.i(TAG, line);
        runOnUiThread(() -> logView.append(line + "\n"));
    }

    private static void readFully(InputStream in, byte[] buf, int len) throws IOException {
        int off = 0;
        while (off < len) {
            int n = in.read(buf, off, len - off);
            if (n < 0) {
                throw new IOException("EOF after " + off + "/" + len + " bytes");
            }
            off += n;
        }
    }

    private static String toHexPrefix(byte[] data, int count) {
        StringBuilder sb = new StringBuilder();
        int n = Math.min(count, data.length);
        for (int i = 0; i < n; i++) {
            sb.append(String.format("%02x", data[i] & 0xFF));
        }
        return sb.toString();
    }

    private void bootAndAttest() {
        try {
            Class<?> vmmCls = Class.forName("android.system.virtualmachine.VirtualMachineManager");
            Class<?> cfgCls = Class.forName("android.system.virtualmachine.VirtualMachineConfig");
            Class<?> builderCls = Class.forName("android.system.virtualmachine.VirtualMachineConfig$Builder");
            Class<?> vmCls = Class.forName("android.system.virtualmachine.VirtualMachine");
            Class<?> cbCls = Class.forName("android.system.virtualmachine.VirtualMachineCallback");

            Object vmm = getSystemService(vmmCls);
            if (vmm == null) {
                appendLog("ERR: VirtualMachineManager is null");
                return;
            }

            Object builder = builderCls.getConstructor(Context.class).newInstance(this);
            builderCls.getMethod("setProtectedVm", boolean.class).invoke(builder, true);
            builderCls.getMethod("setPayloadBinaryName", String.class).invoke(builder, "libaegis_payload.so");
            builderCls.getMethod("setMemoryBytes", long.class).invoke(builder, 256L * 1024L * 1024L);
            builderCls.getMethod("setDebugLevel", int.class).invoke(
                    builder, cfgCls.getField("DEBUG_LEVEL_NONE").getInt(null));
            Object config = builderCls.getMethod("build").invoke(builder);

            Object vm = vmmCls.getMethod("getOrCreate", String.class, cfgCls).invoke(vmm, VM_NAME, config);

            InvocationHandler handler = (proxy, method, args) -> {
                String name = method.getName();
                if ("toString".equals(name)) return "AegisVmCallback";
                if ("hashCode".equals(name)) return System.identityHashCode(proxy);
                if ("equals".equals(name)) return proxy == args[0];

                if ("onPayloadStarted".equals(name)) {
                    new Thread(() -> runAttestQuote(vmCls, args[0])).start();
                } else if ("onPayloadFinished".equals(name)) {
                    appendLog("CALLBACK: onPayloadFinished exitCode=" + args[1]);
                } else if ("onError".equals(name)) {
                    appendLog("CALLBACK: onError code=" + args[1] + " msg=" + args[2]);
                } else if ("onStopped".equals(name)) {
                    appendLog("CALLBACK: onStopped reason=" + args[1]);
                    appendLog("ATTEST_QUOTE_COMPLETE");
                }
                return null;
            };

            Object cb = Proxy.newProxyInstance(cbCls.getClassLoader(), new Class<?>[]{cbCls}, handler);
            vmCls.getMethod("setCallback", Executor.class, cbCls).invoke(vm, executor, cb);
            vmCls.getMethod("run").invoke(vm);
        } catch (Throwable t) {
            Throwable cause = (t.getCause() != null) ? t.getCause() : t;
            appendLog("BOOT_ERR: " + cause.getClass().getSimpleName() + ": " + cause.getMessage());
            Log.e(TAG, "bootAndAttest failed", t);
        }
    }

    private byte[] callEnclave(Method connectVsock, Object vm, byte op, byte[] payload, int maxRetries)
            throws Throwable {
        ParcelFileDescriptor pfd = null;
        Throwable lastErr = null;
        for (int i = 0; i < maxRetries; i++) {
            try {
                pfd = (ParcelFileDescriptor) connectVsock.invoke(vm, VSOCK_PORT);
                break;
            } catch (Throwable t) {
                lastErr = (t.getCause() != null) ? t.getCause() : t;
                Thread.sleep(100);
            }
        }
        if (pfd == null) {
            throw (lastErr != null) ? lastErr : new IOException("connectVsock returned null");
        }

        try (ParcelFileDescriptor sock = pfd;
             FileOutputStream out = new FileOutputStream(sock.getFileDescriptor());
             FileInputStream in = new FileInputStream(sock.getFileDescriptor())) {

            int frameLen = 1 + payload.length;
            byte[] req = new byte[4 + frameLen];
            req[0] = (byte) ((frameLen >>> 24) & 0xFF);
            req[1] = (byte) ((frameLen >>> 16) & 0xFF);
            req[2] = (byte) ((frameLen >>> 8) & 0xFF);
            req[3] = (byte) (frameLen & 0xFF);
            req[4] = op;
            System.arraycopy(payload, 0, req, 5, payload.length);
            out.write(req);
            out.flush();

            byte[] hdr = new byte[24];
            readFully(in, hdr, 24);
            String magic = new String(hdr, 0, 4, StandardCharsets.US_ASCII);
            if (!"AGPQ".equals(magic)) {
                throw new IOException("bad magic: " + magic);
            }
            int bodyLen = ((hdr[8] & 0xFF) << 24) | ((hdr[9] & 0xFF) << 16)
                    | ((hdr[10] & 0xFF) << 8) | (hdr[11] & 0xFF);

            byte[] body = new byte[bodyLen];
            readFully(in, body, bodyLen);
            return body;
        }
    }

    private void runAttestQuote(Class<?> vmCls, Object vm) {
        try {
            Method connectVsock = vmCls.getMethod("connectVsock", long.class);

            byte[] pk = callEnclave(connectVsock, vm, OP_PUBKEY, new byte[0], 40);
            appendLog(String.format("SEALED_DSA_PK: %dB fp=%s...", pk.length, toHexPrefix(pk, 8)));

            byte[] challenge = new byte[32];
            new SecureRandom().nextBytes(challenge);

            byte[] resp = callEnclave(connectVsock, vm, OP_ATTEST, challenge, 15);
            int noteLen = resp.length - 4627;
            if (noteLen <= 0) {
                appendLog("QUOTE_ERR: short response len=" + resp.length);
                callEnclave(connectVsock, vm, OP_QUIT, new byte[0], 15);
                return;
            }
            String note = formatQuoteDisplay(resp, noteLen);
            byte[] sig = Arrays.copyOfRange(resp, noteLen, resp.length);

            byte[] verReq = new byte[sig.length + challenge.length + 64];
            System.arraycopy(sig, 0, verReq, 0, sig.length);
            System.arraycopy(challenge, 0, verReq, sig.length, challenge.length);
            if (pk == null || pk.length < 64) {
                throw new IllegalStateException("Invalid sealed PK length");
            }
            System.arraycopy(pk, 0, verReq, sig.length + challenge.length, 64);

            byte[] verRes = callEnclave(connectVsock, vm, OP_VERIFY, verReq, 15);
            appendLog(String.format("QUOTE [%s]: sig=%dB ver=%s",
                    note, sig.length, new String(verRes, StandardCharsets.UTF_8).trim()));

            callEnclave(connectVsock, vm, OP_QUIT, new byte[0], 15);
        } catch (Throwable t) {
            Throwable cause = (t.getCause() != null) ? t.getCause() : t;
            appendLog("VSOCK_ERR: " + cause.getClass().getSimpleName() + ": " + cause.getMessage());
            Log.e(TAG, "runAttestQuote failed", t);
        }
    }

    private static String formatQuoteDisplay(byte[] resp, int noteLen) {
        int len = Math.max(0, Math.min(noteLen, resp.length));
        byte[] prefix = "AEGIS_ML_DSA_87_QUOTE".getBytes(StandardCharsets.US_ASCII);
        boolean hasPrefix = len >= prefix.length;
        for (int i = 0; hasPrefix && i < prefix.length; i++) {
            if (resp[i] != prefix[i]) hasPrefix = false;
        }
        int start = hasPrefix ? prefix.length : 0;
        StringBuilder sb = new StringBuilder(hasPrefix ? "AEGIS_ML_DSA_87_QUOTE:" : "");
        for (int i = start; i < len; i++) {
            sb.append(String.format("%02x", resp[i] & 0xFF));
        }
        return sb.toString();
    }
}

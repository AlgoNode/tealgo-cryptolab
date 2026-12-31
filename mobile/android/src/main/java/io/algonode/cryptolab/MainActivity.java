package io.algonode.cryptolab;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.AtomicFile;
import android.view.WindowManager;
import android.widget.ImageView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.activity.ComponentActivity;
import androidx.activity.OnBackPressedCallback;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.camera.view.PreviewView;
import com.google.android.material.textfield.TextInputEditText;
import companion.Approval;
import companion.Companion;
import companion.Device;
import companion.Key;
import companion.Payment;
import companion.Sequence;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends ComponentActivity {
  private static final String KEY = "signer.age", POLICY = "wallet.json";
  private static final int KEY_LIMIT = 4096, POLICY_LIMIT = 512 * 1024;
  private static final ExecutorService worker = Executors.newSingleThreadExecutor();
  private final Handler timer = new Handler(Looper.getMainLooper());
  private volatile int generation;
  private boolean atHome;
  private Device wallet;
  private ScannerView camera;
  private TextInputEditText password, repeat;
  private byte[] export;
  private String pending;

  private final androidx.activity.result.ActivityResultLauncher<String> permission =
      registerForActivityResult(
          new ActivityResultContracts.RequestPermission(),
          granted -> {
            if (granted && wallet != null) startScan();
            else notice("Camera access is off. You can open a request file.");
          });

  private final androidx.activity.result.ActivityResultLauncher<Intent> documents =
      registerForActivityResult(
          new ActivityResultContracts.StartActivityForResult(),
          result -> {
            Uri uri = result.getData() == null ? null : result.getData().getData();
            String action = pending;
            pending = null;
            byte[] output = export;
            export = null;
            if (result.getResultCode() != RESULT_OK || uri == null || action == null) return;
            if (!"content".equals(uri.getScheme())) {
              notice("Choose a local document.");
              return;
            }
            if (output != null) {
              work(
                  "Saving file",
                  () -> {
                    try (var stream = getContentResolver().openOutputStream(uri, "wt")) {
                      if (stream == null) throw new IOException();
                      stream.write(output);
                    }
                    return true;
                  },
                  ok -> {
                    home();
                    notice("File saved");
                  });
              return;
            }
            work(
                "Reading local file",
                () -> read(uri, action.equals(POLICY) ? POLICY_LIMIT : KEY_LIMIT),
                raw -> {
                  switch (action) {
                    case KEY -> keyPrompt(null, raw, true);
                    case POLICY ->
                        work(
                            "Checking wallet",
                            () -> Companion.openPolicy(raw),
                            device -> trust(device, raw));
                    case "request" -> {
                      Device current = wallet;
                      if (current != null)
                        work("Checking payment", () -> current.request(raw), this::review);
                      else home();
                    }
                  }
                });
          });

  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    getOnBackPressedDispatcher()
        .addCallback(
            this,
            new OnBackPressedCallback(true) {
              @Override
              public void handleOnBackPressed() {
                if (atHome) finish();
                else home();
              }
            });
    if (storage(POLICY).getBaseFile().exists()) {
      work(
          "Opening wallet",
          () -> Companion.openPolicy(storage(POLICY).readFully()),
          device -> {
            wallet = device;
            home();
          });
    } else home();
  }

  @Override
  protected void onStop() {
    super.onStop();
    // Keep only the public policy when returning from another app.
    if (!atHome && !isFinishing()) home();
  }

  @Override
  protected void onDestroy() {
    reset();
    super.onDestroy();
  }

  private void reset() {
    generation++;
    timer.removeCallbacksAndMessages(null);
    if (camera != null) {
      camera.close();
      camera = null;
    }
    if (password != null) {
      password.getText().clear();
      password = null;
    }
    if (repeat != null) {
      repeat.getText().clear();
      repeat = null;
    }
    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
  }

  private Page page(String title) {
    reset();
    atHome = false;
    Page page = new Page(this, title);
    setContentView(page);
    return page;
  }

  private void notice(String message) {
    Toast.makeText(this, message, Toast.LENGTH_LONG).show();
  }

  private void fail(Exception err) {
    Page p = page("Could not continue");
    String message = err.getMessage();
    p.warning(
        err instanceof IOException
            ? "Check the chosen file and local storage."
            : message == null ? "Check the input and try again." : message);
    p.action("Back to wallet", true, this::home);
  }

  private interface Receive<T> {
    void accept(T result) throws Exception;
  }

  private <T> void work(String title, Callable<T> job, Receive<T> done) {
    page(title).info("Working locally on this device…");
    int token = generation;
    worker.execute(
        () -> {
          try {
            T value = job.call();
            runOnUiThread(
                () -> {
                  if (token != generation) return;
                  try {
                    done.accept(value);
                  } catch (Exception err) {
                    fail(err);
                  }
                });
          } catch (Exception err) {
            runOnUiThread(
                () -> {
                  if (token == generation) fail(err);
                });
          }
        });
  }

  private AtomicFile storage(String name) {
    return new AtomicFile(new File(getNoBackupFilesDir(), name));
  }

  private void store(String name, byte[] data) throws IOException {
    var target = storage(name);
    if (name.equals(KEY) && target.getBaseFile().exists())
      throw new IOException("Key already exists");
    var stream = target.startWrite();
    try {
      stream.write(data);
      target.finishWrite(stream);
    } catch (IOException e) {
      target.failWrite(stream);
      throw e;
    }
  }

  private byte[] read(Uri uri, int limit) throws IOException {
    try (var stream = getContentResolver().openInputStream(uri)) {
      if (stream == null) throw new IOException();
      byte[] buf = new byte[4096];
      var out = new ByteArrayOutputStream();
      int count;
      while ((count = stream.read(buf)) != -1) {
        if (count + out.size() > limit) throw new IOException("File too large");
        out.write(buf, 0, count);
      }
      return out.toByteArray();
    }
  }

  private void choose(String name, byte[] data) {
    pending = name;
    export = data;
    Intent intent =
        new Intent(data == null ? Intent.ACTION_OPEN_DOCUMENT : Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE)
            .setType(data == null ? "*/*" : "application/octet-stream")
            .putExtra(Intent.EXTRA_LOCAL_ONLY, true);
    if (data != null) intent.putExtra(Intent.EXTRA_TITLE, name);
    documents.launch(intent);
  }

  private void home() {
    boolean hasKey = storage(KEY).getBaseFile().exists();
    Page p = page(hasKey ? "Your wallet" : "Set up your signer");
    atHome = true;
    if (!hasKey) {
      p.info(
          "Create an encrypted key here or import a clwallet .age file. Keep an offline backup"
              + " before funding.");
      p.action("Create signing key", true, this::createKey);
      p.action("Import encrypted key", false, () -> choose(KEY, null));
      p.warning("Experimental wallet   ·   Use test funds");
      return;
    }
    if (wallet != null) {
      p.info(wallet.mode());
      p.action("Scan payment request", true, this::scan);
      p.action("Open request file", false, () -> choose("request", null));
      p.detail("WALLET ADDRESS", wallet.address());
      p.detail("GENESIS HASH", wallet.genesis());
    } else {
      p.info(
          "Send your public key to the coordinator. Import the verified wallet policy to begin"
              + " signing.");
    }
    p.action(
        "Show public key QR",
        wallet == null,
        () -> {
          try {
            keyPrompt(null, storage(KEY).readFully(), false);
          } catch (IOException e) {
            fail(e);
          }
        });
    p.action(
        wallet == null ? "Import wallet policy" : "Review another policy",
        false,
        () -> choose(POLICY, null));
    p.action(
        "Back up encrypted key",
        false,
        () -> {
          try {
            choose(KEY, storage(KEY).readFully());
          } catch (IOException e) {
            fail(e);
          }
        });
    p.warning("Experimental wallet   ·   Use test funds");
  }

  private void trust(Device device, byte[] raw) {
    Page p = page("Verify wallet");
    p.warning(
        "Compare both values with an independent trusted record before accepting this policy.");
    p.detail("AUTHORIZATION", device.mode());
    p.detail("ESCROW ADDRESS", device.address());
    p.detail("GENESIS HASH", device.genesis());
    p.action(
        "I checked both values",
        true,
        () -> {
          try {
            store(POLICY, raw);
            wallet = device;
            home();
          } catch (IOException e) {
            fail(e);
          }
        });
    p.action("Cancel", false, this::home);
  }

  private void createKey() {
    Page p = page("Choose key type");
    p.info(
        "Use ML-DSA-65 for quorum and hybrid wallets. A hybrid also needs a separate Ed25519"
            + " signer.");
    p.action("ML-DSA-65", true, () -> keyPrompt("mldsa65", null, true));
    p.action("ML-DSA-44", false, () -> keyPrompt("mldsa44", null, true));
    p.action("Ed25519 for hybrid", false, () -> keyPrompt("ed25519", null, true));
    p.action("Cancel", false, this::home);
  }

  private static byte[] secret(TextInputEditText field) {
    ByteBuffer bytes = StandardCharsets.UTF_8.encode(CharBuffer.wrap(field.getText()));
    byte[] result = new byte[bytes.remaining()];
    bytes.get(result);
    if (bytes.hasArray()) Arrays.fill(bytes.array(), (byte) 0);
    field.getText().clear();
    return result;
  }

  private void keyPrompt(String kind, byte[] raw, boolean install) {
    Page p = page(kind != null ? "Protect your key" : "Unlock key");
    if (kind != null)
      p.info(
          "Use a unique passphrase of at least 12 bytes. A lost passphrase cannot be recovered.");
    password = p.field("Passphrase", true);
    if (kind != null) repeat = p.field("Repeat passphrase", true);
    p.action(
        kind != null ? "Create encrypted key" : "Unlock",
        true,
        () -> {
          byte[] pass = secret(password);
          if (repeat != null) {
            byte[] again = secret(repeat);
            boolean same = Arrays.equals(pass, again);
            Arrays.fill(again, (byte) 0);
            if (!same) {
              Arrays.fill(pass, (byte) 0);
              notice("Passphrases differ");
              return;
            }
          }
          work(
              kind == null ? "Checking key" : "Creating key",
              () -> {
                try {
                  return kind == null
                      ? Companion.openKey(raw, pass)
                      : Companion.generate(kind, pass);
                } finally {
                  Arrays.fill(pass, (byte) 0);
                }
              },
              (Key key) -> {
                if (install) store(KEY, key.encrypted());
                play("Public key", key.publicQR(), null);
              });
        });
    p.action("Cancel", false, this::home);
  }

  private void scan() {
    if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
      startScan();
    else permission.launch(Manifest.permission.CAMERA);
  }

  private void startScan() {
    Page p = page("Scan request");
    int token = generation;
    PreviewView view = new PreviewView(this);
    view.setMinimumHeight(p.dp(300));
    view.setImplementationMode(PreviewView.ImplementationMode.COMPATIBLE);
    view.setScaleType(PreviewView.ScaleType.FIT_CENTER);
    p.add(view, 18);
    TextView progress = p.info("Fit the full QR code and white border in view.");
    p.action("Cancel scan", false, this::home);
    camera =
        new ScannerView(
            this,
            view,
            wallet.scanner(),
            worker,
            text -> {
              if (token == generation) progress.setText(text);
            },
            tx -> {
              if (token == generation) review(tx);
            },
            error -> {
              if (token == generation) fail(error);
            });
    camera.start();
    timer.postDelayed(
        () -> {
          if (token == generation) {
            home();
            notice("Scan timed out");
          }
        },
        120000);
  }

  private void review(Payment tx) {
    Page p = page("Review payment");
    String id = tx.id();
    p.detail("AMOUNT IN ALGO", tx.amount());
    p.detail("RECIPIENT", tx.recipient());
    p.detail("FEE", tx.fee());
    p.detail("VALID ROUNDS", tx.rounds());
    p.detail("SENDER", wallet.address());
    p.detail("GENESIS ID", tx.network());
    p.detail("GENESIS HASH", wallet.genesis());
    p.detail("NOTE", tx.note());
    p.detail("LEASE", tx.lease());
    p.detail("TRANSACTION ID", id);
    p.warning(
        "Check the full payment and transaction ID independently. An approval can authorize"
            + " spending.");
    TextInputEditText confirm = p.field("Last 8 characters of transaction ID", false);
    password = p.field("Passphrase", true);
    p.action(
        "Sign this payment",
        true,
        () -> {
          if (!confirmed(id, confirm.getText().toString())) {
            notice("Transaction ID does not match");
            return;
          }
          byte[] pass = secret(password);
          work(
              "Signing locally",
              () -> {
                try {
                  return tx.sign(storage(KEY).readFully(), pass, id);
                } finally {
                  Arrays.fill(pass, (byte) 0);
                }
              },
              (Approval a) -> play("Owner " + a.owner() + " approval", a.qr(), a.data()));
        });
    p.action("Reject payment", false, this::home);
  }

  static boolean confirmed(String id, String typed) {
    return id.length() == 52 && typed.length() == 8 && id.endsWith(typed);
  }

  private void play(String title, Sequence sequence, byte[] approval) {
    work(
        "Preparing QR",
        () -> {
          Bitmap[] frames = new Bitmap[(int) sequence.count()];
          for (int i = 0; i < frames.length; i++) {
            byte[] png = sequence.frame(i);
            frames[i] = BitmapFactory.decodeByteArray(png, 0, png.length);
            if (frames[i] == null) throw new IOException();
          }
          return frames;
        },
        frames -> showFrames(title, frames, approval));
  }

  void showFrames(String title, Bitmap[] frames, byte[] approval) {
    Page p = page(title);
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    ImageView image = new ImageView(this);
    image.setContentDescription(title + " QR code");
    image.setAdjustViewBounds(true);
    image.setScaleType(ImageView.ScaleType.FIT_CENTER);
    p.add(image, 16);
    TextView counter = p.info("");
    class Playback implements Runnable {
      int index;
      boolean running = frames.length > 1;

      void show() {
        image.setImageBitmap(frames[index]);
        counter.setText(
            getString(running ? R.string.playing : R.string.paused, index + 1, frames.length));
        timer.removeCallbacks(this);
        if (running) timer.postDelayed(this, 800);
      }

      @Override
      public void run() {
        index = (index + 1) % frames.length;
        show();
      }
    }
    Playback player = new Playback();
    player.show();
    if (frames.length > 1) {
      p.action(
          "Pause / resume",
          false,
          () -> {
            player.running = !player.running;
            player.show();
          });
      p.action(
          "Next frame",
          false,
          () -> {
            player.running = false;
            player.run();
          });
    }
    if (approval != null)
      p.action("Save approval file", false, () -> choose("approval.json", approval));
    else
      p.info(
          "Scan this public key with the coordinator. Back up the encrypted key from the home"
              + " screen.");
    p.action("Done", true, this::home);
  }
}

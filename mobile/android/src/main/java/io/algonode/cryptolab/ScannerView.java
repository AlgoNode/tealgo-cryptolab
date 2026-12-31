package io.algonode.cryptolab;

import android.util.Size;
import androidx.activity.ComponentActivity;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.core.resolutionselector.ResolutionSelector;
import androidx.camera.core.resolutionselector.ResolutionStrategy;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import companion.Payment;
import companion.Scanner;
import java.util.concurrent.Executor;
import java.util.function.Consumer;

// CameraX keeps the latest frame. All frames for this request are consumed
// serially, and the scanner never receives image data after navigation.
final class ScannerView {
  private final ComponentActivity activity;
  private final PreviewView view;
  private final Scanner scanner;
  private final Executor worker;
  private final Consumer<String> progress;
  private final Consumer<Payment> success;
  private final Consumer<Exception> error;
  private ProcessCameraProvider provider;
  private volatile boolean closed;
  private long lastFrame;

  ScannerView(
      ComponentActivity activity,
      PreviewView view,
      Scanner scanner,
      Executor worker,
      Consumer<String> progress,
      Consumer<Payment> success,
      Consumer<Exception> error) {
    this.activity = activity;
    this.view = view;
    this.scanner = scanner;
    this.worker = worker;
    this.progress = progress;
    this.success = success;
    this.error = error;
  }

  void start() {
    var future = ProcessCameraProvider.getInstance(activity);
    future.addListener(
        () -> {
          if (closed) return;
          try {
            provider = future.get();
            var preview = new Preview.Builder().build();
            preview.setSurfaceProvider(view.getSurfaceProvider());
            var resolution =
                new ResolutionSelector.Builder()
                    .setResolutionStrategy(
                        new ResolutionStrategy(
                            new Size(1280, 720),
                            ResolutionStrategy.FALLBACK_RULE_CLOSEST_HIGHER_THEN_LOWER))
                    .build();
            var analysis =
                new ImageAnalysis.Builder()
                    .setResolutionSelector(resolution)
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build();
            analysis.setAnalyzer(worker, this::analyze);
            var lens =
                provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)
                    ? CameraSelector.DEFAULT_BACK_CAMERA
                    : CameraSelector.DEFAULT_FRONT_CAMERA;
            provider.bindToLifecycle(activity, lens, preview, analysis);
          } catch (Exception e) {
            error.accept(
                new IllegalStateException("Camera unavailable. Open a request file instead."));
          }
        },
        activity.getMainExecutor());
  }

  private void analyze(ImageProxy image) {
    try {
      long now = android.os.SystemClock.elapsedRealtime();
      if (closed || now - lastFrame < 100) return;
      lastFrame = now;
      var plane = image.getPlanes()[0];
      var bytes = plane.getBuffer();
      if (plane.getPixelStride() != 1 || bytes.remaining() > 16 * 1024 * 1024)
        throw new IllegalStateException("Unsupported camera image");
      byte[] data = new byte[bytes.remaining()];
      bytes.get(data);
      long previous = scanner.count();
      var payment = scanner.scan(data, image.getWidth(), image.getHeight(), plane.getRowStride());
      if (payment != null) {
        closed = true;
        activity.runOnUiThread(() -> success.accept(payment));
      } else if (previous != scanner.count()) {
        String message = "Received " + scanner.count() + " of " + scanner.total() + " frames";
        activity.runOnUiThread(() -> progress.accept(message));
      }
    } catch (Exception e) {
      closed = true;
      activity.runOnUiThread(() -> error.accept(e));
    } finally {
      image.close();
    }
  }

  void close() {
    closed = true;
    if (provider != null) provider.unbindAll();
  }
}

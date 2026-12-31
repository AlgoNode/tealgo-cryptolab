package io.algonode.cryptolab;

import static org.junit.Assert.*;

import android.text.method.PasswordTransformationMethod;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.annotation.Config;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 34)
public class MainActivityTest {
  private List<TextView> all(View v) {
    var result = new ArrayList<TextView>();
    if (v instanceof TextView text) result.add(text);
    if (v instanceof ViewGroup group)
      for (int i = 0; i < group.getChildCount(); i++) result.addAll(all(group.getChildAt(i)));
    return result;
  }

  private TextView find(MainActivity activity, String label) {
    return all(activity.getWindow().getDecorView()).stream()
        .filter(t -> label.contentEquals(t.getText()))
        .findFirst()
        .orElseThrow();
  }

  @Test
  public void setupAndBackground() {
    try (var controller = Robolectric.buildActivity(MainActivity.class).setup()) {
      MainActivity a = controller.get();
      assertTrue(
          (a.getWindow().getAttributes().flags & WindowManager.LayoutParams.FLAG_SECURE) != 0);
      find(a, "Create signing key").performClick();
      find(a, "ML-DSA-65").performClick();
      List<EditText> fields = new ArrayList<>();
      for (TextView view : all(a.getWindow().getDecorView())) {
        if (view instanceof EditText edit) {
          fields.add(edit);
          assertFalse(edit.isSaveEnabled());
          assertTrue(edit.getTransformationMethod() instanceof PasswordTransformationMethod);
          edit.setText("test input");
          CharSequence visible =
              edit.getTransformationMethod().getTransformation(edit.getText(), edit);
          assertFalse(visible.toString().contains("test"));
        }
      }
      assertEquals(2, fields.size());
      controller.pause().stop();
      for (EditText edit : fields) assertEquals(0, edit.length());
    }
  }

  @Test
  public void approvalPlayback() {
    try (var controller = Robolectric.buildActivity(MainActivity.class).setup()) {
      var activity = controller.get();
      var loop = org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper());
      var frames = new android.graphics.Bitmap[3];
      for (int i = 0; i < frames.length; i++)
        frames[i] =
            android.graphics.Bitmap.createBitmap(64, 64, android.graphics.Bitmap.Config.ARGB_8888);
      activity.showFrames("Approval", frames, new byte[] {1, 2});
      find(activity, activity.getString(R.string.playing, 1, 3));
      loop.idleFor(java.time.Duration.ofMillis(810));
      find(activity, activity.getString(R.string.playing, 2, 3));
      find(activity, "Pause / resume").performClick();
      loop.idleFor(java.time.Duration.ofSeconds(2));
      find(activity, activity.getString(R.string.paused, 2, 3));
      find(activity, "Next frame").performClick();
      find(activity, activity.getString(R.string.paused, 3, 3));
      find(activity, "Pause / resume").performClick();
      loop.idleFor(java.time.Duration.ofMillis(810));
      find(activity, activity.getString(R.string.playing, 1, 3));
      find(activity, "Done").performClick();
      assertEquals(
          0,
          activity.getWindow().getAttributes().flags
              & WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }
  }

  @Test
  public void confirmationRequiresAllEight() {
    String id = "A".repeat(44) + "ABCDEFGH";
    assertTrue(MainActivity.confirmed(id, "ABCDEFGH"));
    assertFalse(MainActivity.confirmed(id, "BCDEFGH"));
    assertFalse(MainActivity.confirmed(id, "ABCDEFGZ"));
    assertFalse(MainActivity.confirmed(id, ""));
  }
}

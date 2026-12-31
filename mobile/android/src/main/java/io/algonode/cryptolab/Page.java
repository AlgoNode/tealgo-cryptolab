package io.algonode.cryptolab;

import android.content.Context;
import android.graphics.Typeface;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.textfield.TextInputEditText;
import com.google.android.material.textfield.TextInputLayout;

// Shared Android controls for the signer. Values are always plain text.
final class Page extends ScrollView {
  private static final int MINT = 0xff68e2c7,
      WHITE = 0xffedf5ff,
      MUTED = 0xffb3c5d7,
      GOLD = 0xffffbd77;
  private static final int TITLE = 30, BODY = 16, LABEL = 13, VALUE = 15;
  private final LinearLayout column;

  public Page(Context context) {
    this(context, "CryptoLab");
  }

  Page(Context context, String title) {
    super(context);
    setFillViewport(true);
    setSaveEnabled(false);
    ViewCompat.setOnApplyWindowInsetsListener(
        this,
        (view, insets) -> {
          var pad =
              insets.getInsets(
                  WindowInsetsCompat.Type.systemBars()
                      | WindowInsetsCompat.Type.displayCutout()
                      | WindowInsetsCompat.Type.ime());
          view.setPadding(pad.left, pad.top, pad.right, pad.bottom);
          return insets;
        });
    column = new LinearLayout(context);
    column.setOrientation(LinearLayout.VERTICAL);
    column.setPadding(dp(20), dp(16), dp(20), dp(32));
    addView(column);
    TextView brand = text("CRYPTOLAB     /     OFFLINE SIGNER", LABEL, MINT);
    brand.setLetterSpacing(0.1f);
    brand.setGravity(Gravity.CENTER_VERTICAL);
    brand.setCompoundDrawablesWithIntrinsicBounds(R.drawable.mark, 0, 0, 0);
    brand.setCompoundDrawablePadding(dp(9));
    add(brand, 0);
    add(text(title, TITLE, WHITE), 18);
  }

  int dp(int n) {
    return Math.round(n * getResources().getDisplayMetrics().density);
  }

  void add(View view, int gap) {
    var lp = new LinearLayout.LayoutParams(LayoutParams.MATCH_PARENT, LayoutParams.WRAP_CONTENT);
    lp.topMargin = dp(gap);
    column.addView(view, lp);
  }

  private TextView text(String value, int size, int color) {
    var v = new TextView(getContext());
    v.setText(value);
    v.setTextSize(size);
    v.setTextColor(color);
    v.setLineSpacing(0, 1.12f);
    v.setSaveEnabled(false);
    return v;
  }

  TextView info(String value) {
    TextView v = text(value, BODY, MUTED);
    add(v, 12);
    return v;
  }

  void warning(String value) {
    add(text(value, BODY, GOLD), 12);
  }

  void detail(String name, String value) {
    var box = new MaterialCardView(getContext());
    box.setRadius(dp(16));
    box.setCardBackgroundColor(0xff152536);
    box.setCardElevation(0);
    var rows = new LinearLayout(getContext());
    rows.setOrientation(LinearLayout.VERTICAL);
    rows.setPadding(dp(16), dp(12), dp(16), dp(14));
    rows.addView(text(name, LABEL, MINT));
    TextView data = text(value, VALUE, WHITE);
    data.setTypeface(Typeface.MONOSPACE);
    data.setPadding(0, dp(5), 0, 0);
    data.setHyphenationFrequency(android.text.Layout.HYPHENATION_FREQUENCY_NONE);
    rows.addView(data);
    box.addView(rows);
    add(box, 10);
  }

  void action(String label, boolean primary, Runnable onClick) {
    var button =
        new MaterialButton(
            getContext(),
            null,
            primary
                ? com.google.android.material.R.attr.materialButtonStyle
                : com.google.android.material.R.attr.materialButtonOutlinedStyle);
    button.setMinHeight(dp(56));
    button.setText(label);
    button.setTextSize(BODY);
    button.setAllCaps(false);
    button.setFilterTouchesWhenObscured(true);
    button.setOnClickListener(v -> onClick.run());
    add(button, 10);
  }

  TextInputEditText field(String label, boolean secret) {
    var box = new TextInputLayout(getContext());
    box.setHint(label);
    var edit = new TextInputEditText(box.getContext());
    edit.setSaveEnabled(false);
    edit.setImportantForAutofill(IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
    edit.setInputType(
        InputType.TYPE_CLASS_TEXT
            | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            | (secret
                ? InputType.TYPE_TEXT_VARIATION_PASSWORD
                : InputType.TYPE_TEXT_FLAG_CAP_CHARACTERS));
    edit.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING | EditorInfo.IME_ACTION_DONE);
    edit.setSingleLine(true);
    if (secret)
      edit.setTransformationMethod(android.text.method.PasswordTransformationMethod.getInstance());
    edit.setFilterTouchesWhenObscured(true);
    box.addView(edit);
    add(box, 14);
    return edit;
  }
}

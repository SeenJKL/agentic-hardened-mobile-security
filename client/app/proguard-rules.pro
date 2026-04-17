# ── VulnLab ProGuard — Aggressive Research Variant ───────────────────────────
# Goal: Maximum renaming and structural flattening to hinder reverse-engineering.

# ── Required Entry Points (Keep Minimum) ──────────────────────────────────────

# Keep Application class name (Manifest entry point)
-keep class com.vulnlab.client.VulnLabApp {
    public <init>();
}

# Keep Activity names for Manifest, but obfuscate all members (fields/methods)
-keepnames class com.vulnlab.client.ui.MainActivity

# ── Networking & Data (Retrofit + Gson) ───────────────────────────────────────

# Keep Retrofit interface annotations but allow renaming the interface itself
-keepclassmembers,allowobfuscation interface com.vulnlab.client.api.VulnLabApi {
    @retrofit2.http.* <methods>;
}

# Keep generic signatures (Crucial for Retrofit's reflection-based return types)
-keepattributes Signature, *Annotation*, Enums

# Keep model fields for Gson serialization (Field names must match JSON keys)
# Class names will be obfuscated using the dictionary.
-keepclassmembers class com.vulnlab.client.model.** {
    <fields>;
}

# ── Jetpack Compose & Coroutines ──────────────────────────────────────────────

# Compose requires specific classes to exist for its positional memoization
-keep class androidx.compose.** { *; }
-keepclassmembers class androidx.compose.** { *; }

# Coroutines: Keep internal names used for stack trace recovery and dispatching
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-keepclassmembernames class kotlinx.coroutines.android.HandlerContext {
    volatile <fields>;
}

# ── Library Suppressions & Optimization ───────────────────────────────────────

-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn retrofit2.**
-dontwarn kotlinx.**
-dontwarn androidx.**
-dontwarn kotlin.**

# ── Debugging & Crash Reporting ──────────────────────────────────────────────
# Keep line numbers for mapping crash reports (standard practice)
-keepattributes SourceFile, LineNumberTable
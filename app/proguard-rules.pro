# WorkManager instantiates workers via reflection
-keep class org.vaultsync.app.sync.AutoSyncWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}

# Keep readable stack traces for the local-only CrashLogStore in release builds
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Strip verbose/debug logging calls if added in future
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
}

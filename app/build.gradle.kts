plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "org.vaultsync.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.vaultsync.app"
        minSdk = 28
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0-alpha"

        val rawDropboxKey = (project.findProperty("DROPBOX_APP_KEY") as String?)
            ?: System.getenv("DROPBOX_APP_KEY")
            ?: ""
        val escapedDropboxKey = rawDropboxKey
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
        buildConfigField("String", "DROPBOX_APP_KEY", "\"$escapedDropboxKey\"")
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources.excludes += setOf("META-INF/NOTICE*", "META-INF/LICENSE*")
    }
}

dependencies {
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.compose.material3:material3:1.3.1")
    implementation("androidx.compose.ui:ui:1.7.6")
    implementation("androidx.documentfile:documentfile:1.0.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.json:json:20240303")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}

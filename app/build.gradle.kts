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

        // Public OAuth 2.0 + PKCE client_id (not a secret). Override via -PDROPBOX_APP_KEY or env var.
        val rawDropboxKey = (project.findProperty("DROPBOX_APP_KEY") as String?)
            ?.takeIf { it.isNotBlank() }
            ?: System.getenv("DROPBOX_APP_KEY")?.takeIf { it.isNotBlank() }
            ?: "incktp9pzy62vb0"
        val escapedDropboxKey = rawDropboxKey
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
        buildConfigField("String", "DROPBOX_APP_KEY", "\"$escapedDropboxKey\"")
    }

    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            vcsInfo {
                include = false
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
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
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.documentfile:documentfile:1.0.1")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
    testImplementation("org.json:json:20240303")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}

tasks.register<JavaExec>("unpackVse3") {
    group = "vaultsync"
    description = "Decrypt a downloaded VSE3 encrypted folder into a plain Obsidian vault on PC."
    dependsOn("compileDebugUnitTestKotlin")
    mainClass.set("org.vaultsync.app.crypto.Vse3UnpackerKt")
    classpath = files(
        layout.buildDirectory.dir("intermediates/javac/debug/compileDebugJavaWithJavac/classes"),
        layout.buildDirectory.dir("intermediates/built_in_kotlinc/debug/compileDebugKotlin/classes"),
        configurations.getByName("debugUnitTestRuntimeClasspath")
    )
    doFirst {
        val src = (project.findProperty("src") as String?) ?: error("Pass -Psrc=/path/to/VaultSyncEncrypted")
        val dst = (project.findProperty("dst") as String?) ?: error("Pass -Pdst=/path/to/OutVault")
        val extra = if (project.hasProperty("recovery")) listOf("--recovery") else emptyList()
        args = listOf(src, dst) + extra
    }
}

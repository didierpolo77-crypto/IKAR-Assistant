plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.kapt")
    id("dev.flutter.flutter-gradle-plugin")
}

// Keep Android dependencies available while allowing Flutter's plugin repository.
repositories {
    google()
    mavenCentral()
}

android {
    namespace = "com.ikar.assistant"
    compileSdk = 35

    // GitHub Actions supplies a monotonically increasing run number so every
    // published APK can be installed as an update over the previous release.
    val ciRunNumber = System.getenv("GITHUB_RUN_NUMBER")?.toIntOrNull() ?: 0
    val releaseStorePath = System.getenv("ANDROID_KEYSTORE_PATH")
    val releaseStorePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD")
    val releaseKeyAlias = System.getenv("ANDROID_KEY_ALIAS")
    val releaseKeyPassword = System.getenv("ANDROID_KEY_PASSWORD")

    defaultConfig {
        val firebaseWebApiKey = (project.findProperty("FIREBASE_WEB_API_KEY") as String?) ?: System.getenv("FIREBASE_WEB_API_KEY") ?: ""
        applicationId = "com.ikar.assistant"
        // Hev 2.20.0 declares API 29 as its minimum. This also matches the
        // Android Q+ API used for reliable per-flow UID attribution.
        minSdk = 29
        targetSdk = 34
        versionCode = 70 + ciRunNumber
        versionName = "0.70.$ciRunNumber"
        buildConfigField("String", "FIREBASE_WEB_API_KEY", "\"$firebaseWebApiKey\"")
        ndk { abiFilters += "armeabi-v7a" }
        externalNativeBuild {
            cmake {
                // YARA and OpenSSL static archives currently exist only for ARMv7.
                abiFilters += "armeabi-v7a"
            }
        }
    }

    val releaseSigningConfigured =
        !releaseStorePath.isNullOrBlank() &&
        !releaseStorePassword.isNullOrBlank() &&
        !releaseKeyAlias.isNullOrBlank() &&
        !releaseKeyPassword.isNullOrBlank()

    signingConfigs {
        create("release") {
            // Do not make debug builds depend on release-only secrets.
            // Release tasks are guarded below and still fail closed if signing is absent.
            if (releaseSigningConfigured) {
                storeFile = file(releaseStorePath!!)
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
            // Resource shrinking requires code shrinking; keep both disabled for debug.
            isShrinkResources = false
        }
        release {
            isMinifyEnabled = false
            // No resource shrinking until R8 code shrinking is deliberately enabled.
            isShrinkResources = false
            signingConfig = signingConfigs.getByName("release")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        buildConfig = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    ndkVersion = "27.2.12479018"

    // Require credentials only when a release APK/AAB is actually requested.
    // Keep this callback inside the Android DSL scope so it can read the
    // releaseSigningConfigured value declared above.
    gradle.taskGraph.whenReady {
        val releasePackagingRequested = allTasks.any { task ->
            task.name.contains("Release", ignoreCase = true) &&
                (task.name.startsWith("assemble") ||
                 task.name.startsWith("bundle") ||
                 task.name.startsWith("package"))
        }
        if (releasePackagingRequested && !releaseSigningConfigured) {
            throw GradleException(
                "Release signing is not configured. Add ANDROID_KEYSTORE_PATH, " +
                    "ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS and ANDROID_KEY_PASSWORD."
            )
        }
    }
}

flutter {
    source = "../flutter"
}

dependencies {
    // Downloaded and SHA-256 verified by scripts/fetch-hev-socks5-tunnel.sh in CI.
    implementation(files("libs/hev-socks5-tunnel.aar"))
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("com.google.mlkit:text-recognition:16.0.1")
    implementation("androidx.room:room-runtime:2.8.5")
    implementation("androidx.room:room-ktx:2.8.5")
    implementation("androidx.documentfile:documentfile:1.0.1")
    implementation("androidx.work:work-runtime-ktx:2.10.1")
    kapt("androidx.room:room-compiler:2.8.5")
    testImplementation("junit:junit:4.13.2")
}

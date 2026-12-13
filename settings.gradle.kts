pluginManagement {
    val flutterSdkPath = run {
        val properties = java.util.Properties()
        val localProperties = file("local.properties")
        if (localProperties.exists()) {
            localProperties.inputStream().use { properties.load(it) }
        }
        properties.getProperty("flutter.sdk")
            ?: System.getenv("FLUTTER_ROOT")
            ?: error("Flutter SDK introuvable. Définis flutter.sdk dans local.properties ou FLUTTER_ROOT.")
    }
    includeBuild("$flutterSdkPath/packages/flutter_tools/gradle")
    repositories {
        google()
        // Google-hosted Maven Central mirror reduces transient 429 failures.
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2/") }
        mavenCentral()
        gradlePluginPortal()
    }
}
plugins {
    id("dev.flutter.flutter-plugin-loader") version "1.0.0"
    // Keep AGP and KGP in the same settings plugin classloader.
    id("com.android.application") version "8.11.1" apply false
    id("org.jetbrains.kotlin.android") version "2.2.20" apply false
}
dependencyResolutionManagement {
    // Flutter's Gradle plugin registers its own Maven repository at project level.
    // Prefer project repositories and declare Google's/Maven Central explicitly in app/build.gradle.kts.
    repositoriesMode.set(RepositoriesMode.PREFER_PROJECT)
    repositories {
        google()
        // Fallback mirror for Maven Central artifacts when the primary endpoint is rate-limited.
        maven { url = uri("https://maven-central.storage-download.googleapis.com/maven2/") }
        mavenCentral()
    }
}
rootProject.name = "IKAR-Assistant"
include(":app")

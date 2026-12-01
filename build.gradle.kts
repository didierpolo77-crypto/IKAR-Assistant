plugins {
    // Keep the Android and Kotlin Gradle plugins on a mutually supported
    // toolchain. Flutter's current stable Gradle plugin requires this modern
    // plugin DSL rather than a legacy buildscript classpath.
    id("com.android.application") version "8.11.1" apply false
    id("org.jetbrains.kotlin.android") version "2.2.20" apply false
    id("org.jetbrains.kotlin.kapt") version "2.2.20" apply false
}

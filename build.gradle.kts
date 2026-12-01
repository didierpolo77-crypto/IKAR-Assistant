plugins {
    id("com.android.application") version "8.7.3" apply false
    // Keep Kotlin Gradle plugin aligned with the version bundled by Flutter's
    // included Gradle build to avoid an unknown-version classpath collision.
    id("org.jetbrains.kotlin.android") version "2.2.20" apply false
    id("org.jetbrains.kotlin.kapt") version "2.2.20" apply false
}

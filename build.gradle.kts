plugins {
    id("com.android.application") version "8.7.3" apply false
    // Flutter's included Gradle build supplies Kotlin Gradle plugins on the
    // build classpath. Do not pin a second version here: Gradle cannot compare
    // the already-loaded plugin's version and rejects the duplicate request.
    id("org.jetbrains.kotlin.android") apply false
    id("org.jetbrains.kotlin.kapt") apply false
}

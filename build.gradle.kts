plugins {
    // Pin only the Android Gradle Plugin here. Flutter's included Gradle build
    // places Kotlin Gradle plugins on the build classpath; requesting a second
    // version (even with apply false) makes Gradle reject the unknown classpath version.
    id("com.android.application") version "8.11.1" apply false
}

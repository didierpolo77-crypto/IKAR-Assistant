buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        // Keep Android Gradle Plugin and Kotlin plugin on the same project
        // classpath so Kotlin's Android integration can resolve BaseExtension.
        classpath("com.android.tools.build:gradle:8.7.3")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.20")
    }
}

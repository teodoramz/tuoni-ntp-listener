version = "0.1.0"

plugins {
    java
    id("com.gradleup.shadow") version "9.2.2"
}

repositories {
    mavenCentral()
}

dependencies {
    compileOnly(project(":sdk-stub"))
    compileOnly("org.slf4j:slf4j-api:2.0.9")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.19.0")
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

tasks.jar { enabled = false }
tasks.shadowJar { enabled = false }

val listenerJar by tasks.registering(com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar::class) {
    group = "shadow"
    archiveBaseName.set("ntp-listener")
    archiveClassifier.set("")
    from(sourceSets.main.get().output)
    configurations = listOf(project.configurations.runtimeClasspath.get())

    manifest {
        attributes(
            "Plugin-Id" to "ntpc2.listener.ntp",
            "Plugin-Version" to project.version.toString(),
            "Plugin-Provider" to "ntpc2",
            "Plugin-Name" to "NTP Listener",
            "Plugin-Description" to "NTP listener — tunnels C2 traffic inside standard NTP packets on UDP/123."
        )
    }
}

tasks.assemble { dependsOn(listenerJar) }

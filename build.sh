#!/bin/bash
# Build APK Analyzer without Gradle.
# Needs: JDK 17+, aapt, d8 (Android build-tools), zipalign, apksigner, android.jar (API 34).
# Usage: ANDROID_JAR=/path/android.jar D8_JAR=/path/d8.jar KEYSTORE=my.jks KS_ALIAS=alias KS_PASS=pass ./build.sh
set -e
cd "$(dirname "$0")/app"
A=${ANDROID_JAR:?set ANDROID_JAR}
rm -rf ../out && mkdir -p ../out/gen ../out/cls ../out/dex
aapt package -f -M AndroidManifest.xml -S res -I $A -J ../out/gen -F ../out/base.apk
javac --release 8 -nowarn -encoding UTF-8 -cp $A -d ../out/cls $(find src ../out/gen -name '*.java')
java -cp ${D8_JAR:?set D8_JAR} com.android.tools.r8.D8 --min-api 21 --lib $A --output ../out/dex $(find ../out/cls -name '*.class')
(cd ../out/dex && zip -q ../base.apk classes.dex)
zipalign -f 4 ../out/base.apk ../out/aligned.apk
apksigner sign --ks ${KEYSTORE:?set KEYSTORE} --ks-key-alias ${KS_ALIAS:?} --ks-pass pass:${KS_PASS:?} --out ../out/APK-Analyzer.apk ../out/aligned.apk
echo "Built out/APK-Analyzer.apk"

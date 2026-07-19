/* jni_bridge.c -- optional JNI layer using DYNAMIC registration.
 *
 * Instead of exporting Java_com_example_Native_verify (a symbol any analyst
 * greps for), we register the native at JNI_OnLoad via RegisterNatives, so
 * the export table stays clean. Compiled only when <jni.h> is available
 * (i.e. under the Android NDK); the host test build skips it.
 */
#if defined(__has_include)
#  if __has_include(<jni.h>)
#    define HAVE_JNI 1
#  endif
#endif

#ifdef HAVE_JNI
#include <jni.h>
#include <string.h>

/* implemented in protect.c */
int license_verify(const char *key);

/* ---- change this to your real class name ---- */
#define TARGET_CLASS "com/example/app/NativeGuard"

static jboolean nativeVerify(JNIEnv *env, jclass clazz, jstring jkey) {
    (void)clazz;
    const char *key = (*env)->GetStringUTFChars(env, jkey, NULL);
    int ok = license_verify(key ? key : "");
    if (key) (*env)->ReleaseStringUTFChars(env, jkey, key);
    return ok ? JNI_TRUE : JNI_FALSE;
}

static const JNINativeMethod kMethods[] = {
    { "verify", "(Ljava/lang/String;)Z", (void *)nativeVerify },
};

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK)
        return JNI_ERR;
    jclass c = (*env)->FindClass(env, TARGET_CLASS);
    if (!c) return JNI_ERR;
    if ((*env)->RegisterNatives(env, c, kMethods,
            (jint)(sizeof(kMethods) / sizeof(kMethods[0]))) != 0)
        return JNI_ERR;
    return JNI_VERSION_1_6;
}
#endif /* HAVE_JNI */

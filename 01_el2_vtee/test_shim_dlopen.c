#include "km_parcel.h"

#include <android/binder_ibinder.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

typedef AIBinder_Class *(*fn_cls_def)(
    const char *,
    AIBinder_Class_onCreate,
    AIBinder_Class_onDestroy,
    AIBinder_Class_onTransact
);

static void *test_onCreate(void *a) { (void)a; return NULL; }
static void test_onDestroy(void *u) { (void)u; }
static binder_status_t test_onTransact(AIBinder *b, transaction_code_t c, const AParcel *in, AParcel *out) {
    (void)b; (void)c; (void)in; (void)out;
    return STATUS_INVALID_OPERATION;
}

int main(int argc, char **argv) {
    const char *ndk_path = (argc > 1) ? argv[1] : "./android.hardware.security.keymint-V3-ndk.so";

    void *ndk_handle = dlopen(ndk_path, RTLD_NOW);
    if (!ndk_handle) {
        fprintf(stderr, "FAIL: dlopen(%s) failed: %s\n", ndk_path, dlerror());
        return 1;
    }
    printf("[1] dlopen(%s): OK\n", ndk_path);

    void *shim_handle = dlopen("libvtee_hal_shim.so", RTLD_NOW | RTLD_NOLOAD);
    if (!shim_handle) {
        fprintf(stderr, "FAIL: libvtee_hal_shim.so was NOT auto-loaded via DT_NEEDED: %s\n", dlerror());
        return 1;
    }
    printf("[2] libvtee_hal_shim.so auto-loaded (RTLD_NOLOAD): OK (%p)\n", shim_handle);

    fn_cls_def vtee_fn = (fn_cls_def)dlsym(shim_handle, "VTEE_Binder_Cls_defin");
    if (!vtee_fn) {
        fprintf(stderr, "FAIL: dlsym(VTEE_Binder_Cls_defin) failed: %s\n", dlerror());
        return 1;
    }
    printf("[3] dlsym(VTEE_Binder_Cls_defin): OK (%p)\n", (void *)vtee_fn);

    AIBinder_Class *km_cls = vtee_fn(KM_IKEYMINT_DESC ".test", test_onCreate, test_onDestroy, test_onTransact);
    AIBinder_Class *other_cls = vtee_fn("android.hardware.security.keymint.IRemotelyProvisionedComponent.test",
                                        test_onCreate, test_onDestroy, test_onTransact);
    AIBinder_Class *exact_km_cls = vtee_fn(KM_IKEYMINT_DESC, test_onCreate, test_onDestroy, test_onTransact);
    if (!km_cls || !other_cls || !exact_km_cls) {
        fprintf(stderr, "FAIL: VTEE_Binder_Cls_defin returned NULL (km=%p other=%p exact=%p)\n",
                (void *)km_cls, (void *)other_cls, (void *)exact_km_cls);
        return 1;
    }
    printf("[4] VTEE_Binder_Cls_defin call check: OK (exact_km=%p other=%p)\n",
           (void *)exact_km_cls, (void *)other_cls);
    printf("SHIM_DLOPEN_TEST=PASS\n");
    return 0;
}

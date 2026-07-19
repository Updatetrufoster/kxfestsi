#ifndef OBF_H
#define OBF_H
/*
 * Per-function Hikari obfuscation annotations.
 *
 * Hikari reads a function's __attribute__((annotate("..."))) string and enables
 * the matching pass FOR THAT FUNCTION ONLY. This lets you flatten/obfuscate the
 * hot, security-critical functions (the interpreter, AES, license entry) without
 * paying the size/speed cost of flattening the whole library.
 *
 * Recognised tokens (space-separated in one annotate string):
 *   fla     control-flow flattening
 *   bcf     bogus control flow
 *   sub     instruction substitution
 *   split   basic-block splitting
 *   indibr  indirect branching
 *   icall   indirect calls
 *   antihook  anti inline/PLT hook
 *
 * Active only when built with -DUSE_HIKARI=1 (see CMakeLists.txt); with any
 * other compiler the macros vanish, so the sources still build normally.
 */
#if defined(USE_HIKARI)
#  define OBF(str)   __attribute__((annotate(str)))
#else
#  define OBF(str)
#endif

/* Ready-made combos. Tune per function to trade strength vs. speed. */
#define OBF_MAX   OBF("fla bcf sub split indibr")  /* heaviest: cold critical code */
#define OBF_CORE  OBF("fla sub split")             /* strong, cheaper: hot loops */
#define OBF_LITE  OBF("sub split")                 /* light: perf-sensitive paths */

#endif

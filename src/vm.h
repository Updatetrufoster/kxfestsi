#ifndef VM_H
#define VM_H
#include <stdint.h>
#include <stddef.h>

/* Runs the virtualized license check on `input` (len bytes).
   Returns 1 on match, 0 otherwise. The real logic lives only as
   randomized bytecode (see tools/gen_vm.py + src/vm_program.h). */
int vm_check(const unsigned char *input, size_t len);

#endif

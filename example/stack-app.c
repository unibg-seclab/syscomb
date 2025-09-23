#include <stdio.h>

__attribute__((noinline))
void func_c() {
	printf("in func_c\n");
}

__attribute__((noinline))
void func_b() {
	printf("in func_b\n");
	func_c();
}

__attribute__((noinline))
void func_a() {
	printf("in func_a\n");
	func_b();
}

int main() {
	printf("in main\n");
        func_a();
	printf("back in main\n");        
	func_c();
}

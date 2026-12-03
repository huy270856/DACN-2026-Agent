#include <windows.h>
#include <stdio.h>
static unsigned h(const char*s){unsigned r=5381;while(*s)r=r*33+*s++;return r;}
int main(int c,char**v){FILE*f=fopen(v[1],"rb");char b[64];if(!f)return 1;size_t n=fread(b,1,63,f);b[n]=0;fclose(f);printf("%u\n",h(b));return 0;}

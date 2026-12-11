#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
volatile long counter;
int shared;
static void* worker(void* p) {
  for (int i = 0; i < 1000; i++) {
    /* Atomic so that no update is lost, even if recording preempts a worker
       mid-update: the tests expect shared to end at 10000. */
    __atomic_fetch_add(&shared, (int)(long)p, __ATOMIC_RELAXED);
    if (i % 100 == 0)
      printf("worker %ld i=%d\n", (long)p, i);
  }
  return NULL;
}
static void spin(long n) {
  for (long i = 0; i < n; i++)
    counter++;
}
int main(int argc, char** argv) {
  pthread_t t[4];
  for (long i = 0; i < 4; i++)
    pthread_create(&t[i], NULL, worker, (void*)(i + 1));
  for (int i = 0; i < 4; i++)
    pthread_join(t[i], NULL);
  printf("shared=%d\n", shared);
  spin(argc > 1 ? atol(argv[1]) : 0); /* long busy loop to test timeouts */
  shared = -1;
  printf("done counter=%ld\n", counter);
  return 0;
}

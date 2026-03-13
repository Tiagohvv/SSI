#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

int main() {
    int file_d = open("/etc/passwd", O_WRONLY | O_APPEND);
    
    if (file_d < 0) {
        perror("Não foi possível efetuar o open do '/etc/passwd'");
        exit(1);
    }

    printf("File Descriptor para /etc/passwd atual: %d\n", file_d);

    /* Correção do exploit de fd vazado (leak) */
    close(file_d);
    
    setuid(getuid());
    execl("/bin/sh", "sh", NULL);
    
    return 0;
}

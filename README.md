# TA-048 Redes - Trabajo Práctico 2: SDN / NAT

## Integrantes - Grupo 11
- Ezequiel Urbina - 112374
- Mateo Requejo - 110109
- Ignacio Berango - 111453
- Elbio Irala - 109583
- Carlos Eduardo Castillo - 108535

## Entorno de Trabajo y Ejecución

### Requisitos

- Python 3
- Mininet
- POX controller
- netcat-openbsd (`sudo apt install netcat-openbsd`)

### Instalación de POX

Clonar el repositorio oficial:
https://github.com/noxrepo/pox.git

### Ubicación del controlador

El archivo (`protorouter.py`) debe ubicarse en el directorio `pox/ext/`

### Ejecución del controlador

Desde una terminal, ejecutar:  
`python3 pox/pox.py [log.level --DEBUG] protorouter`

### Ejecución de la topología

En otra terminal, ejecutar:  
`sudo python3 topo.py`

### Orden de ejecución recomendado

- Iniciar el controlador POX.
- Ejecutar la topología en Mininet.
- Verificar que el switch se conecte al controlador.

### Verificación

**1.** Mantener POX y la topología iniciados como se indica arriba. Obtener los PID de los hosts:

```text
py [(h.name, h.pid) for h in net.hosts]
```

**2.** Abrir varias pestañas. En cada una, ejecutar «Entrar al host» de la siguiente tabla, sustituyendo `PID_H1`, etc., por los números anteriores.

| Pestaña | Entrar al host | TCP | UDP |
| --- | --- | --- | --- |
| h1 A | `sudo mnexec -a PID_H1 bash` | `nc -l 5001` | `nc -u -l 5001` |
| h1 B | `sudo mnexec -a PID_H1 bash` | `nc -l 5002` | `nc -u -l 5002` |
| h1 C | `sudo mnexec -a PID_H1 bash` | `nc -l 5003` | `nc -u -l 5003` |
| h2 | `sudo mnexec -a PID_H2 bash` | `nc -p 40000 200.0.0.1 5001` | `nc -u -p 40000 200.0.0.1 5001` |
| h3 | `sudo mnexec -a PID_H3 bash` | `nc -p 40000 200.0.0.1 5002` | `nc -u -p 40000 200.0.0.1 5002` |
| h4 | `sudo mnexec -a PID_H4 bash` | `nc -p 40000 200.0.0.1 5003` | `nc -u -p 40000 200.0.0.1 5003` |

**3.** Probar TCP y UDP por separado: iniciar los servidores antes que los clientes. Escribir mensajes en ambos sentidos y comprobar que llegan a la otra terminal. Detener `nc` con `Ctrl+C` antes de cambiar de prueba.

**4.** Justo después de intercambiar mensajes, ejecutar en la CLI de Mininet:

```text
h2 ip neigh show
h1 ip neigh show
sh ovs-ofctl dump-flows s1
```

Deben verse vecinos ARP dinámicos y reglas NAT en ambos sentidos. Las reglas NAT deben expirar. Para probar conexiones nuevas, cerrar los `nc` y repetir UDP desde los servidores.

También podemos visualizar el proceso de envío de mensajes ARP usando tcpdump en la interfaz pública y privada del switch:

```text
tcpdump -n -e -l -i s1-eth1 'arp or tcp or udp'
tcpdump -n -e -l -i s1-eth2 'arp or tcp or udp'
```

**5.** Cambiar las IP de los hosts dentro de sus subredes y sus MAC en `topo.py`, y repetir la demostración usando la nueva IP de h1. Al reiniciar, consultar nuevamente los PID.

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
sh ovs-vsctl show
py [(h.name, h.pid) for h in net.hosts]
```

**2.** Abrir seis pestañas. En cada una, ejecutar «Entrar al host» de la siguiente tabla, sustituyendo `PID_H1`, etc., por los números anteriores.

| Pestaña | Entrar al host | TCP | UDP |
| --- | --- | --- | --- |
| h1 A | `sudo mnexec -a PID_H1 bash` | `nc -lnv 5001` | `nc -ulnv 5001` |
| h1 B | `sudo mnexec -a PID_H1 bash` | `nc -lnv 5002` | `nc -ulnv 5002` |
| h1 C | `sudo mnexec -a PID_H1 bash` | `nc -lnv 5003` | `nc -ulnv 5003` |
| h2 | `sudo mnexec -a PID_H2 bash` | `nc -nv -p 40000 200.0.0.1 5001` | `nc -un -p 40000 200.0.0.1 5001` |
| h3 | `sudo mnexec -a PID_H3 bash` | `nc -nv -p 40000 200.0.0.1 5002` | `nc -un -p 40000 200.0.0.1 5002` |
| h4 | `sudo mnexec -a PID_H4 bash` | `nc -nv -p 40000 200.0.0.1 5003` | `nc -un -p 40000 200.0.0.1 5003` |

**3.** Escribir mensajes en cada cliente y desde cada servidor. h1 debe mostrar origen `200.0.0.254` con distintos puertos públicos, aunque los clientes usan el mismo puerto privado `40000`.

**4.** Justo después de intercambiar mensajes, ejecutar en la CLI de Mininet:

```text
h2 ip neigh show
h1 ip neigh show
sh ovs-ofctl dump-flows s1
```

Deben verse vecinos ARP dinámicos y reglas NAT en ambos sentidos. Las reglas NAT deben expirar. Para probar conexiones nuevas, cerrar los `nc` y repetir UDP desde los servidores.

**5.** Cambiar las IP de los hosts dentro de sus subredes y sus MAC en `topo.py`, y repetir la demostración usando la nueva IP de h1. Al reiniciar, consultar nuevamente los PID.

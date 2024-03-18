# WORK IN PROGRESS
The code still needs cleaning and more implementation

# MalwareTracesPythonServer
Python server that manages the analysis of network requests made by a specified program 

## Usage
The files in this repository must be placed in the folder `C:\malwareTraces\`

After installing the required dependencies, just start the server
```powershell
python3.exe .\server.py
```

All the binaries required by the server are already compiled.

## API Endpoints

- `/upload-program` - POST

Upload an executable with a POST request.

```bash
curl -X POST -F "file=@/home/user/program.exe" http://pyserver.ip/upload-program
```

- `/download-program` - POST

Make the server download an executable from a web server.

```bash
curl -i -XPOST --data 'url=https://example.com/program.exe' https://pyserver.ip/download-program
```

- `/start` - POST JSON

Start the analysis process.

Accept as parameter the `program_name` and the `arguments` (optional).


```bash
curl -i -H "Content-Type: application/json" -XPOST --data '{"program" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 google.com"}' http://pyserver.ip/start
```

- `/stop` - POST JSON

Stop the analysis process.



```bash
curl -i -H "Content-Type: application/json" -XPOST --data '{"command" : "C:/Windows/System32/ping.exe", "args" : "-a -n 3 google.com"}' http://pyserver.ip/stop
```


- `/get-logs` - GET

Get a `logs.zip` containing the log in CSV format.

```bash
curl -XGET 'http://pyserver.ip/get-logs' > result.zip
```





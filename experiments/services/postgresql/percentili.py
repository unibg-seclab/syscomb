import numpy as np
import glob
import sys
import os

#INDICE CORRETTO: 2 (terza colonna, 'time' - latenza in microsecondi)
LATENCY_COLUMN_INDEX = 2 

def analizza_log_pgbench_definitivo(percorsi_file):
    """
    Carica e unisce i dati di latenza ('time', colonna 2) da tutti i file di log 
    separati da spazi per calcolare i percentili aggregati (P95 e P99).
    """
    latenze_totali = []
    
    
    for filepath in percorsi_file:
        print(f"Caricamento dati da: {os.path.basename(filepath)}")
        try:
            
            dati_latenza = np.loadtxt(
                filepath, 
                delimiter=' ', 
                usecols=(LATENCY_COLUMN_INDEX,), 
                dtype=np.float64, 
                comments=None 
            )
            
            
            if dati_latenza.ndim == 0:
                latenze_totali.append(dati_latenza)
            else:
                latenze_totali.extend(dati_latenza.tolist())

        except FileNotFoundError:
            print(f"ERRORE: File non trovato: {filepath}")
        except Exception as e:
            print(f"ERRORE durante l'analisi di {filepath}. Ignorato. Dettagli: {e}")

    if not latenze_totali:
        print(" Nessun dato di latenza valido trovato. Il risultato è vuoto.")
        return

    
    latenze_array = np.array(latenze_totali)

    p90_us = np.percentile(latenze_array, 90)
    p95_us = np.percentile(latenze_array, 95)
    p99_us = np.percentile(latenze_array, 99)
    media_us = np.mean(latenze_array)
    
    p90_ms = p90_us / 1000.0
    p95_ms = p95_us / 1000.0
    p99_ms = p99_us / 1000.0
    media_ms = media_us / 1000.0
    
    
    print("\n" + "=" * 45)
    print("ANALISI PGBENCH - RISULTATI AGGREGATI")
    print("=" * 45)
    print(f"Numero totale di transazioni analizzate: {len(latenze_totali):,}")
    print(f"Latenza Media (AVG):                   {media_ms:.3f} ms")
    print("-" * 45)
    print(f"Percentile 90 (P90):                    {p90_ms:.3f} ms")
    print(f"Percentile 95 (P95):                    {p95_ms:.3f} ms")
    print(f"Percentile 99 (P99):                    {p99_ms:.3f} ms")
    print("-" * 45)

if __name__ == "__main__":
    
    file_log = glob.glob("log_enforcing_errno/pgbench_log.*") 
    
    if not file_log:
        print("Nessun file di log trovato (cercando 'pgbench_log.*').")
        print("Assicurati che i file siano nella directory corrente.")
        sys.exit(1)

    analizza_log_pgbench_definitivo(file_log)
import os
import requests
import json
import subprocess
import urllib3
import ssl
import re
from datetime import datetime
from dotenv import load_dotenv

# Carregar variáveis de ambiente
load_dotenv()

NETBOX_URL = os.getenv("NETBOX_URL", "https://netbox.seudominio.com.br/api/")
NETBOX_TOKEN = "INFORME-SEU-TOKEN-AQUI"
HEADERS = {
    "Authorization": f"Token {NETBOX_TOKEN}",
    "Content-Type": "application/json"
}

# Desabilitar warning de Certificado
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Criar contexto SSL sem verificação
context = ssl._create_unverified_context()

# Faixa de IPs para escanear
NETWORK_RANGE = [ "192.168.1.0/24", "172.16.0.0/24", "10.0.0.0/16" ]

def get_ptr_record(ip):
    """ Obtém o registro PTR (reverso) do IP usando nslookup """
    try:
        result = subprocess.run(["nslookup", ip], capture_output=True, text=True)

        # Procura pelo nome no resultado do nslookup
        for line in result.stdout.split("\n"):
            line_lower = line.lower()
            if "name =" in line_lower or "name:" in line_lower:
                # Usar regex para extrair o nome
                match = re.search(r'name\s*[=:]\s*([^\s]+)', line, re.IGNORECASE)
                if match:
                    name = match.group(1).rstrip('.')
                    if name and name != ip:
                        print(f"  [DEBUG] DNS encontrado: {name}")
                        return name.lower()
        
        # Se não encontrar no stdout, tenta no stderr
        for line in result.stderr.split("\n"):
            line_lower = line.lower()
            if "name =" in line_lower or "name:" in line_lower:
                match = re.search(r'name\s*[=:]\s*([^\s]+)', line, re.IGNORECASE)
                if match:
                    name = match.group(1).rstrip('.')
                    if name and name != ip:
                        print(f"  [DEBUG] DNS encontrado (stderr): {name}")
                        return name.lower()
                    
    except Exception as e:
        print(f"Erro ao obter PTR para {ip}: {e}")
    
    print(f"  [DEBUG] DNS não encontrado para {ip}")
    return None


def scan_network(rede):
    """ Executa um scan com Nmap e retorna uma lista de IPs ativos """
    
    result = subprocess.run(["nmap", "-sn", rede], capture_output=True, text=True)
    active_ips = []

    for line in result.stdout.split("\n"):
        if "Nmap scan report for" in line:
            ip = line.split()[-1]
            ip_clean = ip.strip().strip('()')  # Remove espaços e parênteses
            active_ips.append(ip_clean)

    return active_ips

def find_existing_ip(ip):
    """ Verifica se o IP {ip} já existe no NetBox e retorna os dados se existir """
    try:
        response = requests.get(
            f"{NETBOX_URL}ipam/ip-addresses/",
            headers=HEADERS,
            params={"address": ip},
            verify=False
        )
        
        if response.status_code == 200:
            results = response.json().get("results", [])
            if results:
                return results[0]  # Retorna o primeiro resultado encontrado
    except Exception as e:
        print(f"Erro ao verificar IP {ip}: {e}")
    
    return None

def update_ip(ip, existing_data, mascara, dns_name, descricao):
    """ Atualiza um IP existente no NetBox """
    print(f"Atualizando IP {ip}...")
    
    # Preparar dados para atualização
    data = {
        "address": f"{ip}/{mascara}",
        "status": "active",
        "description": descricao
    }
    
    # Adicionar DNS name apenas se existir e for válido
    if dns_name:
        # Verificar se o DNS name já está no formato correto
        # Remover caracteres especiais e garantir que é um FQDN válido
        dns_name = dns_name.strip().lower()
        # Se não tiver ponto, adicionar .local como fallback
        if '.' not in dns_name:
            dns_name = f"{dns_name}.local"
        data["dns_name"] = dns_name
    
    # ID do IP existente
    ip_id = existing_data.get("id")
    
    if not ip_id:
        print(f"ID não encontrado para o IP {ip}")
        return False
    
    # Fazer a requisição PUT para atualizar
    response = requests.put(
        f"{NETBOX_URL}ipam/ip-addresses/{ip_id}/",
        headers=HEADERS,
        data=data,
        verify=False
    )
    
    if response.status_code == 200:
        print(f"IP {ip} atualizado no NetBox")
        if dns_name:
            print(f"  - DNS reverso atualizado: {dns_name}")
        print(f"  - Descrição atualizada: {descricao}")
        return True
    else:
        print(f"Erro ao atualizar {ip}: {response.status_code} - {response.text}")
        return False

def register_ip(ip, mascara):
    """ Registra ou atualiza um IP ativo no NetBox """
    print(f"\nProcessando IP {ip}")

    # Obter a data atual formatada
    data_atual = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
    
    # Tentar obter o registro PTR
    dns_name = get_ptr_record(ip)
    
    # Construir o campo de descrição
    descricao = f"IP adicionado em {data_atual}"
    
    # Verificar se o IP já existe no NetBox
    existing_ip = find_existing_ip(ip)
    
    if existing_ip:
        print(f"IP {ip} já existe no NetBox. Verificando se há alterações...")
        
        # Verificar se há necessidade de atualização
        precisa_atualizar = False
        dados_existentes = existing_ip
        
        # Verificar se o DNS mudou
        dns_existente = dados_existentes.get("dns_name", "")
        if dns_name and dns_name != dns_existente:
            precisa_atualizar = True
            print(f"  - DNS será atualizado: {dns_existente} -> {dns_name}")
        
        # Verificar se a descrição mudou
        desc_existente = dados_existentes.get("description", "")
        if descricao != desc_existente:
            precisa_atualizar = True
            print(f"  - Descrição será atualizada: {desc_existente} -> {descricao}")
        
        # Verificar se o status precisa ser atualizado
        status_existente = dados_existentes.get("status", {}).get("value", "")
        if status_existente != "active":
            precisa_atualizar = True
            print(f"  - Status será atualizado: {status_existente} -> active")
        
        if precisa_atualizar:
            return update_ip(ip, existing_ip, mascara, dns_name, descricao)
        else:
            print(f"IP {ip} já está atualizado, nenhuma alteração necessária")
            return True
    else:
        # IP não existe, criar novo
        print(f"IP {ip} não encontrado no NetBox. Criando novo registro...")
        
        # Preparar os dados para enviar ao NetBox
        data = {
            "address": f"{ip}/{mascara}",
            "status": "active",
            "description": descricao
        }
        
        # Adicionar DNS name se encontrado
        print(f"dns: {dns_name}")
        if dns_name:
            # Limpar e formatar o DNS name
            dns_name = dns_name.strip().lower()
            # Se não tiver ponto, adicionar .local como fallback
            if '.' not in dns_name:
                dns_name = f"{dns_name}.local"
            data["dns_name"] = dns_name
            print(f"DNS reverso encontrado para {ip}: {dns_name}")
        else:
            print(f"DNS reverso não encontrado para {ip}")
        
        try:
            response = requests.post(
                f"{NETBOX_URL}ipam/ip-addresses/",
                headers=HEADERS,
                json=data,
                verify=False
            )
            
            if response.status_code == 201:
                print(f"IP {ip} cadastrado no NetBox ✅")
                if dns_name:
                    print(f"  - DNS reverso: {dns_name}")
                print(f"  - Descrição: {descricao}")
                return True
            else:
                print(f"Erro ao cadastrar {ip}: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            print(f"Exceção ao cadastrar {ip}: {e}")
            return False

def main():
    """ Função principal do script """
    print("=" * 60)
    print("INICIANDO SCAN DE REDE E CADASTRO NO NETBOX")
    print("=" * 60)
    
    total_ips = 0
    ips_cadastrados = 0
    ips_atualizados = 0
    ips_erro = 0
    
    for lista in NETWORK_RANGE:
        print(f"\n--- Escaneando rede: {lista} ---")
        active_ips = scan_network(lista)
        rede, mascara = lista.split('/')
        
        if not active_ips:
            print(f"Nenhum IP ativo encontrado na rede {lista}")
            continue
            
        print(f"IPs ativos encontrados: {len(active_ips)}")
        total_ips += len(active_ips)
        
        for ip in active_ips:
            if register_ip(ip, mascara):
                # Verificar se foi cadastrado ou atualizado
                existing_ip = find_existing_ip(ip)
                if existing_ip and existing_ip.get("created") != existing_ip.get("last_updated"):
                    ips_atualizados += 1
                else:
                    ips_cadastrados += 1
            else:
                ips_erro += 1
    
    # Resumo final
    print("\n" + "=" * 60)
    print("RESUMO FINAL")
    print("=" * 60)
    print(f"Total de IPs processados: {total_ips}")
    print(f"IPs cadastrados: {ips_cadastrados}")
    print(f"IPs atualizados: {ips_atualizados}")
    print(f"IPs com erro: {ips_erro}")
    print("=" * 60)

if __name__ == "__main__":
    main()

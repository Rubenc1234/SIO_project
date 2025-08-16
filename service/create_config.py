# service/create_config.py
from models import DeviceModel, GroupModel, ConfigSetModel, db

def create_config(name, group, device, user_id, org_id):
    # (pelo autenticaçao user pertence à org)
    # necessário verificar existencia do device, group -> e se tao na org pretendida
    # nome esta disponivel ?

    device = DeviceModel.query.filter_by(id=device, org_id=org_id).first()
    if not device:
        raise ValueError("Device not found or does not belong to the organization.")
    group = GroupModel.query.filter_by(id=group, org_id=org_id).first()
    if not group:
        raise ValueError("Group not found or does not belong to the organization.")
    # verificar se ja existe um config com o mesmo nome
    existing_config = ConfigSetModel.query.filter_by(name=name, org_id=org_id).first()
    if existing_config:
        raise ValueError("A configuration set with this name already exists in the organization.")
    # criar novo config set
    config_set = ConfigSetModel(
        name=name,
        author_id=user_id,
        org_id=org_id,
        group_id=group.id,
        device_id=device.id
    )

    db.session.add(config_set)
    db.session.commit()

    return config_set
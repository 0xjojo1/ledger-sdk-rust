use crate::{Eip712FieldType, Eip712StructDefinitions};

pub enum TypeSchema {
    Primitive { name: String, ty: Eip712FieldType },
    Array { item: Box<TypeSchema> },
    Struct { fields: Vec<Field> },
}

pub struct Field {
    pub name: String,
    pub ty: TypeSchema,
}

pub fn build_schema(
    struct_defs: &Eip712StructDefinitions,
    type_name: &String,
) -> Result<TypeSchema, String> {
    let field_defs = struct_defs.get(type_name).ok_or("not found")?;

    let mut fields = Vec::new();

    for fd in field_defs.iter() {
        let mut ty = if fd.is_struct() {
            let custom_type_name = fd
                .field_type
                .custom_type_name()
                .expect("should exist")
                .to_string();
            build_schema(struct_defs, &custom_type_name)?
        } else {
            let name = fd.type_string();
            TypeSchema::Primitive {
                name,
                ty: fd.field_type.clone(),
            }
        };
        let ty = if fd.is_array() {
            for _ in 0..fd.array_levels.len() {
                ty = TypeSchema::Array { item: Box::new(ty) }
            }
            ty
        } else {
            ty
        };

        fields.push(Field {
            name: fd.name.clone(),
            ty,
        });
    }

    return Ok(TypeSchema::Struct { fields });
}
